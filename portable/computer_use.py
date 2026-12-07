"""Opt-in local Windows GUI: exact app paths, foreground windows, local consent.

Never attach to browsers, credential windows or unrelated desktop sessions.
Capture is a screen rectangle, not a guaranteed occlusion-free window image.
"""
from __future__ import annotations
import io
import secrets
import time
import os
from pathlib import Path
import threading
from .settings import read
from installers.safe_files import no_links, InstallError

TOOLS=("gui_status","gui_windows","gui_view","gui_prepare","gui_commit","gui_cancel")
ACTIONS=frozenset({"click","move","key","type","right_click","double_click","scroll","drag"})
KEYS=frozenset({"TAB","SHIFT+TAB","ESC","BACKSPACE","DELETE","LEFT","RIGHT","UP","DOWN","ENTER","HOME","END","PAGEUP","PAGEDOWN","CTRL+A","CTRL+F","CTRL+S","CTRL+Z","CTRL+Y"})
DIRECTIONS=frozenset({"UP","DOWN","LEFT","RIGHT"})
POINTER_ACTIONS=frozenset({"click","move","right_click","double_click","scroll","drag"})
APP_NAMES={"notepad.exe","code.exe","unity.exe","unity hub.exe","mspaint.exe","blender.exe","devenv.exe"}

def validate_apps(apps, *, exists=False):
    if not isinstance(apps,list) or len(apps)>12 or any(not isinstance(x,str) or len(x)>1024 for x in apps):
        raise ValueError("Invalid GUI application list")
    normalized=[]
    for entry in apps:
        path=Path(entry)
        if not path.is_absolute() or path.name.casefold() not in APP_NAMES or ".." in path.parts or str(path).startswith(("\\\\","//")):
            raise ValueError("Choose an explicit supported desktop application executable")
        if exists:
            no_links(path)
            if not path.is_file():
                raise ValueError("GUI application not found")
        normalized.append(os.path.normcase(str(path)))
    if len(set(normalized))!=len(normalized):
        raise ValueError("Duplicate GUI application")

def make_executor(config, apps, still_allowed, backend=None):
    from agents.windows.gui_input import GUIExecutorV2, Win32InputBackend
    from agents.windows.gui_executor import GUIError, allowed_window, ACTION_TTL_SECONDS
    from agents.windows.chrome_support import window_fingerprint
    from PIL import Image as PILImage
    from mcp.server.fastmcp import Image
    from installers.safe_files import no_links
    paths={os.path.normcase(str(Path(x))) for x in apps}
    class ScopedBackend(Win32InputBackend):
        def _init_signatures(self):
            super()._init_signatures()
            import ctypes
            from ctypes import wintypes
            self.user32.WindowFromPoint.argtypes=[wintypes.POINT]
            self.user32.WindowFromPoint.restype=wintypes.HWND
            self.user32.GetAncestor.argtypes=[wintypes.HWND,wintypes.UINT]
            self.user32.GetAncestor.restype=wintypes.HWND
        def point_owned(self,hwnd,x,y):
            from ctypes import wintypes
            hit=self.user32.WindowFromPoint(wintypes.POINT(x,y))
            return bool(hit and int(self.user32.GetAncestor(hit,2) or 0)==hwnd)
        def check_permission(self):
            if not still_allowed():raise GUIError("GUI permission changed")
        def check_pointer(self,hwnd,x,y):
            self.check_permission()
            if not self.point_owned(hwnd,x,y):
                raise GUIError("Pointer target is covered by another window")
        def approve(self,app,action,hwnd):
            kind=action["kind"]
            details=kind
            if kind in POINTER_ACTIONS:
                details+=f" at ({action['x']}, {action['y']}) relative to window"
            if kind=="drag":
                details+=f" to ({action['end_x']}, {action['end_y']}) over {action['duration_ms']} ms"
            elif kind=="scroll":
                details+=" "+action["key"]
            elif kind=="key":
                details+=" "+action["key"]
            elif kind=="type":
                details+=": "+repr(action["text"])
            elif kind=="capture":
                details+=" (visible window rectangle; overlapping content may be visible)"
            note=f"BLAZAR requests one action.\n\nApplication: {app}\nWindow: {hwnd}\nAction: {details}\n\nYES approves once. NO is default; expires in 15 seconds."
            return self.user32.MessageBoxTimeoutW(0,note,"BLAZAR Portable - local confirmation",0x4|0x30|0x100|0x40000,0,15000)==6
        def execute(self,action,rect,hwnd):
            self.check_permission()
            return super().execute(action,rect,hwnd)

    class ScopedExecutor(GUIExecutorV2):
        def eligible(self,item):
            return (item and item.get("process_created") and
                    item.get("process","").lower() in APP_NAMES and
                    os.path.normcase(str(item.get("process_path") or "")) in paths and allowed_window(item))
        def _target(self,hwnd):
            if not still_allowed():
                raise GUIError("GUI permissions changed; reconnect")
            if not self.backend.desktop_unlocked():
                raise GUIError("Interactive desktop unavailable")
            item=super()._target(hwnd)
            if not self.eligible(item):
                raise GUIError("Application not enrolled")
            no_links(Path(item["process_path"]))
            return item
        def windows(self,include_titles=False,limit=30):
            if type(limit)!=int or not 1<=limit<=60:
                raise GUIError("Limit must be 1..60")
            if not self.backend.desktop_unlocked():
                raise GUIError("Interactive desktop unavailable")
            rows=[self._safe(item,False) for item in self.backend.windows() if self.eligible(item)][:limit]
            return {"ok":True,"count":len(rows),"windows":rows}
        def view(self,hwnd):
            with self._lock:
                item=self._target(hwnd)
                rect=item["rect"]
                width=rect["right"]-rect["left"];height=rect["bottom"]-rect["top"]
                if not (0<width<=8192 and 0<height<=8192 and width*height<=18_000_000):
                    raise GUIError("Capture dimensions exceed limit")
                # A visible desktop capture requires an explicit one-time local
                # confirmation. Never silently capture another person's screen.
                if not self.backend.approve(item["process"],{"kind":"capture"},hwnd):
                    raise GUIError("Capture denied or timed out")
                current=self._target(hwnd)
                if window_fingerprint(current)!=window_fingerprint(item):
                    raise GUIError("Window changed before capture")
                png=self.backend.image(rect)
                current=self._target(hwnd)
                if window_fingerprint(current)!=window_fingerprint(item):
                    raise GUIError("Window changed during capture")
                if len(png)>15_000_000:
                    raise GUIError("Capture too large")
                with PILImage.open(io.BytesIO(png)) as image:
                    image.thumbnail((1280,900))
                    out=io.BytesIO()
                    image.convert("RGB").save(out,format="JPEG",quality=75)
                    raw=out.getvalue()
                if len(raw)>650_000:
                    raise GUIError("Preview exceeds limit")
                return Image(data=raw,format="jpeg")
        def prepare(self,hwnd,kind,**kwargs):
            if kind not in ACTIONS:raise GUIError("Unsupported GUI action")
            x=kwargs.get("x",0);y=kwargs.get("y",0)
            text=kwargs.get("text","");key=kwargs.get("key","")
            end_x=kwargs.get("end_x");end_y=kwargs.get("end_y")
            duration=kwargs.get("duration_ms",350)
            with self._lock:
                item=self._target(hwnd)
                rect=item["rect"]
                def point(px,py):
                    if type(px) is not int or type(py) is not int or not (4<=px<rect["right"]-rect["left"]-4 and 4<=py<rect["bottom"]-rect["top"]-4):
                        raise GUIError("Coordinates outside safe window area")
                    check=getattr(self.backend,"check_pointer",None)
                    if check:check(hwnd,rect["left"]+px,rect["top"]+py)
                plan={"kind":kind}
                if kind in POINTER_ACTIONS:
                    point(x,y);plan.update(x=x,y=y)
                if kind=="drag":
                    point(end_x,end_y)
                    if type(duration) is not int or not 50<=duration<=1500:raise GUIError("Drag duration must be 50..1500 ms")
                    plan.update(end_x=end_x,end_y=end_y,duration_ms=duration)
                if kind=="scroll":
                    if key not in DIRECTIONS:raise GUIError("Scroll direction denied")
                    plan["key"]=key
                if kind=="key":
                    if key not in KEYS:raise GUIError("Key denied")
                    plan["key"]=key
                if kind=="type":
                    if not isinstance(text,str) or not 1<=len(text)<=160 or any(ord(c)<32 or ord(c)>65535 or 0xD800<=ord(c)<=0xDFFF for c in text):
                        raise GUIError("Text must fit local approval; control characters denied")
                    plan["text"]=text
                self._pending={k:v for k,v in self._pending.items() if time.monotonic()-v["created"]<ACTION_TTL_SECONDS}
                if len(self._pending)>=4:raise GUIError("Too many pending actions")
                token="gui-"+secrets.token_hex(16)
                self._pending[token]={"created":time.monotonic(),"window":item,"action":plan,"fingerprint":window_fingerprint(item)}
                summary={k:v for k,v in plan.items() if k!="text"}
                if kind=="type":summary["text_length"]=len(text)
                return {"ok":True,"approval_id":token,"expires_seconds":ACTION_TTL_SECONDS,
                    "target":{"hwnd":hwnd,"process":item["process"]},"action":summary,
                    "requires_local_consent":True,"local_approval_timeout_seconds":15,
                    "executable_in_this_release":True}
        def commit(self,approval_id):
            # Differentiate refusal before input from a partial native action.
            with self._lock:
                plan=self._pending.pop(approval_id,None)
                if plan is None:return {"ok":False,"executed":False,"error":"Unknown or consumed approval"}
                started=False
                try:
                    if time.monotonic()-plan["created"]>ACTION_TTL_SECONDS:raise GUIError("Approval expired")
                    self._verify_unchanged(plan)
                    if not self.backend.modifiers_released():raise GUIError("Modifier keys pressed")
                    if time.monotonic()-self._last_confirmation<3:raise GUIError("Confirmation rate limit")
                    self._last_confirmation=time.monotonic()
                    w=plan["window"];action=plan["action"]
                    if not self.backend.approve(w["process"],action,w["hwnd"]):raise GUIError("Local confirmation denied")
                    if time.monotonic()-plan["created"]>ACTION_TTL_SECONDS:raise GUIError("Approval expired")
                    self._verify_unchanged(plan)
                    if not self.backend.modifiers_released():raise GUIError("Modifier keys pressed")
                    started=True
                    if self.backend.execute(action,w["rect"],w["hwnd"]) is False:raise GUIError("Native action not confirmed")
                    return {"ok":True,"executed":True,"kind":action["kind"],"local_confirmed":True}
                except (GUIError,OSError,ValueError,TypeError,InstallError) as exc:
                    return {"ok":False,"executed":None if started else False,"outcome_unknown":started,
                        "retry_safe":False,"error":str(exc)}
    return ScopedExecutor(config.parent/"unused-gui-captures",backend=backend if backend is not None else ScopedBackend())

class Runtime:
    def __init__(self,config,settings):
        self.config=config
        self.apps=settings["permissions"].get("gui_apps",[])
        self.executor=None
        self.lock=threading.RLock()
    def allowed(self):
        if self.config is None:
            return False
        current=read(self.config)
        return ("computer-use" in current["enabled_modules"] and
                current["permissions"].get("gui_apps",[])==self.apps and bool(self.apps))
    def call(self,method,*args,**kwargs):
        try:
            with self.lock:
                if not self.allowed():
                    self.executor=None
                    raise ValueError("GUI disabled or permissions changed; reconnect")
                if self.executor is None:
                    validate_apps(self.apps,exists=True)
                    self.executor=make_executor(self.config,self.apps,self.allowed)
                return getattr(self.executor,method)(*args,**kwargs)
        except (OSError,ValueError,RuntimeError,InstallError) as exc:
            return {"ok":False,"error":str(exc)}

def register(server,config,settings):
    runtime=Runtime(config,settings)
    @server.tool()
    def gui_status()->dict:
        """Check opted-in desktop status; never capture automatically."""
        return runtime.call("status")
    @server.tool()
    def gui_windows(limit:int=30)->dict:
        """Enumerate only enrolled non-sensitive application windows, with titles redacted."""
        return runtime.call("windows",limit=limit)
    @server.tool()
    def gui_view(hwnd:int):
        """Capture enrolled foreground window rectangle after one local approval."""
        return runtime.call("view",hwnd)
    @server.tool()
    def gui_prepare(hwnd:int,kind:str,x:int=0,y:int=0,text:str="",key:str="",end_x:int|None=None,end_y:int|None=None,duration_ms:int=350)->dict:
        """Prepare click, move, right/double-click, scroll, drag, text or permitted key. No input until local confirmation."""
        return runtime.call("prepare",hwnd,kind,x=x,y=y,text=text,key=key,end_x=end_x,end_y=end_y,duration_ms=duration_ms)
    @server.tool()
    def gui_commit(approval_id:str)->dict:
        """Execute exactly one prepared action only after a local physical confirmation."""
        return runtime.call("commit",approval_id)
    @server.tool()
    def gui_cancel(approval_id:str)->dict:
        """Cancel a prepared action."""
        return runtime.call("cancel",approval_id)
