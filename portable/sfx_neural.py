"""Owner-enrolled Stable Audio Open, isolated per-job ComfyUI process."""
from __future__ import annotations
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
import wave
from contextlib import contextmanager
from installers.safe_files import no_links, InstallError
from agents.windows.browser_job import OwnedBrowserWorkerJob
from .files_terminal import executable_hash, execute_grant
from .terminal_jobs import Journal, digest, get_json
from .settings import read

CHECKPOINT="stable-audio-open-1.0.safetensors"
ENCODER="t5-base.safetensors"
TOOLS=("sfx_neural_status","sfx_neural_start","sfx_job_status","sfx_job_result","sfx_job_cancel","sfx_jobs")

def validate_neural(value,exists=False):
    if not isinstance(value,dict) or set(value)!={"python","main","models"}:
        raise ValueError("Enroll ComfyUI Python, main.py and Stable Audio model directory")
    for key,name in (("python","python.exe"),("main","main.py"),("models",None)):
        raw=value[key]
        if not isinstance(raw,str) or not raw or len(raw)>1024 or not Path(raw).is_absolute() or ".." in Path(raw).parts or raw.startswith(("\\\\","//")):
            raise ValueError("Explicit absolute local paths required")
        if name and Path(raw).name.casefold()!=name:raise ValueError("Select "+name)
    if exists:
        for path in (Path(value["python"]),Path(value["main"]),Path(value["models"])/"checkpoints"/CHECKPOINT,Path(value["models"])/"text_encoders"/ENCODER):
            no_links(path)
            if not path.is_file() or path.stat().st_size==0:raise ValueError("Required Stable Audio dependency missing")
    return value

def spec(prompt,negative,duration_s,seed,steps):
    if not isinstance(prompt,str) or not prompt.strip() or len(prompt)>1500 or any(ord(c)<32 for c in prompt):raise ValueError("Prompt must contain 1..1500 printable characters")
    if not isinstance(negative,str) or len(negative)>1000 or any(ord(c)<32 for c in negative):raise ValueError("Invalid negative prompt")
    if type(duration_s) not in (int,float) or not math.isfinite(duration_s) or not 1<=duration_s<=30:raise ValueError("Duration 1..30 seconds")
    if type(seed) is not int or not 0<=seed<2**32 or type(steps) is not int or not 10<=steps<=50:raise ValueError("Invalid seed or steps")
    return {"prompt":prompt,"negative":negative,"duration_s":duration_s,"seed":seed,"steps":steps}

def workflow(s):
    return {
        "4":{"class_type":"CheckpointLoaderSimple","inputs":{"ckpt_name":CHECKPOINT}},
        "10":{"class_type":"CLIPLoader","inputs":{"clip_name":ENCODER,"type":"stable_audio","device":"cpu"}},
        "6":{"class_type":"CLIPTextEncode","inputs":{"text":s["prompt"],"clip":["10",0]}},
        "7":{"class_type":"CLIPTextEncode","inputs":{"text":s["negative"] or "music, vocals, speech, clipping","clip":["10",0]}},
        "11":{"class_type":"EmptyLatentAudio","inputs":{"seconds":float(s["duration_s"]),"batch_size":1}},
        "3":{"class_type":"KSampler","inputs":{"seed":s["seed"],"steps":s["steps"],"cfg":4.98,"sampler_name":"dpmpp_3m_sde_gpu","scheduler":"exponential","denoise":1.0,"model":["4",0],"positive":["6",0],"negative":["7",0],"latent_image":["11",0]}},
        "12":{"class_type":"VAEDecodeAudio","inputs":{"samples":["3",0],"vae":["4",2]}},
        "20":{"class_type":"SaveAudio","inputs":{"audio":["12",0],"filename_prefix":"portable-sfx"}}}

def native_command(name,args,timeout=12):
    exe=Path(os.environ["SystemRoot"])/"System32"/name
    no_links(exe)
    return subprocess.run([str(exe),*args],stdin=subprocess.DEVNULL,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=timeout,check=True,creationflags=subprocess.CREATE_NO_WINDOW).stdout

def gpu():
    raw=native_command("nvidia-smi.exe",["--query-gpu=index,memory.total,memory.free,utilization.gpu","--format=csv,noheader,nounits"])
    rows=[]
    for line in raw.splitlines():
        if not line.strip():continue
        i,total,free,util=(int(x.strip()) for x in line.split(","))
        rows.append({"index":i,"total_mib":total,"free_mib":free,"utilization":util})
    if not rows:raise ValueError("NVIDIA GPU unavailable")
    return rows[0]

def require_gpu():
    # Do not attach to, interrupt, or share a known user ComfyUI instance.
    command=r"""$ErrorActionPreference='Stop'; @(Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" | Where-Object {$_.CommandLine -match '(?i)^\s*(?:"[^"]+"|\S+)\s+(?:-[A-Za-z]+\s+)*(?:"[^"]*[\\/]main\.py"|[^\s"]*[\\/]main\.py|main\.py)(?:\s|$)'}).Count"""
    powershell=Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    probe=subprocess.run([str(powershell),"-NoProfile","-NonInteractive","-Command",command],capture_output=True,text=True,timeout=15,check=True,creationflags=subprocess.CREATE_NO_WINDOW)
    if int(probe.stdout.strip()):raise ValueError("Existing ComfyUI instance detected; defer generation")
    g=gpu()
    if g["free_mib"]<max(8192,math.ceil(g["total_mib"]*.65)) or g["utilization"]>35:
        raise ValueError("GPU busy or insufficient free VRAM")
    return g

@contextmanager
def lease():
    from ctypes import wintypes
    k=ctypes.WinDLL("kernel32",use_last_error=True)
    k.CreateMutexW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.LPCWSTR];k.CreateMutexW.restype=wintypes.HANDLE
    k.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD];k.WaitForSingleObject.restype=wintypes.DWORD
    k.ReleaseMutex.argtypes=[wintypes.HANDLE];k.CloseHandle.argtypes=[wintypes.HANDLE]
    h=k.CreateMutexW(None,False,"Local\\BlazarPortableStableAudio")
    if not h:raise OSError("Cannot acquire GPU lease")
    own=False
    try:
        own=k.WaitForSingleObject(h,0) in (0,128)
        if not own:raise ValueError("Another Portable audio generation is active")
        yield
    finally:
        if own:k.ReleaseMutex(h)
        k.CloseHandle(h)

def listener_pid(port):
    raw=native_command("netstat.exe",["-ano","-p","tcp"])
    pids=set()
    for line in raw.splitlines():
        parts=line.split()
        if len(parts)==5 and parts[0]=="TCP" and parts[1]==f"127.0.0.1:{port}" and parts[2]=="0.0.0.0:0":
            pids.add(int(parts[4]))
    return next(iter(pids)) if len(pids)==1 else None

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw):raise ValueError("Redirect denied")

def api(port,child,path,body=None):
    if child.poll() is not None or listener_pid(port)!=child.pid:raise ValueError("Isolated ComfyUI listener identity not verified")
    req=urllib.request.Request(f"http://127.0.0.1:{port}"+path,data=None if body is None else json.dumps(body).encode(),headers={"Content-Type":"application/json","Accept":"application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open(req,timeout=8) as res:
        raw=res.read(4_000_001)
    if len(raw)>4_000_000:raise ValueError("ComfyUI response too large")
    return json.loads(raw)

def generate(config,value,s,timeout,cancelled):
    from .sfx_module import preflight
    paths=preflight(config,value);root=paths.check(value["root"]);n=value["neural"]
    validate_neural(n,True)
    with lease():
        g=require_gpu()
        if cancelled():return {"ok":False,"cancelled":True,"not_submitted":True}
        stage=Path(tempfile.mkdtemp(prefix="blazar-neural-",dir=root));no_links(stage)
        base=stage/"runtime";base.mkdir()
        out=stage/"output";out.mkdir()
        model_config=stage/"models.yaml"
        # JSON is valid YAML. Explicit model roots, no model download.
        model_config.write_text(json.dumps({"portable_audio":{"base_path":n["models"],"is_default":True,"checkpoints":"checkpoints","text_encoders":"text_encoders"}}),encoding="utf-8")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        argv=[n["python"],n["main"],"--listen","127.0.0.1","--port",str(port),"--base-directory",str(base),"--output-directory",str(out),"--extra-model-paths-config",str(model_config),"--disable-all-custom-nodes","--disable-api-nodes","--disable-auto-launch","--reserve-vram","2","--disable-smart-memory","--cuda-device",str(g["index"])]
        env={k:v for k,v in os.environ.items() if k.casefold() in {"systemroot","windir","systemdrive","temp","tmp","userprofile","home","localappdata","appdata","programfiles","programfiles(x86)","path","pathext"}}
        env["HF_HUB_OFFLINE"]="1";env["TRANSFORMERS_OFFLINE"]="1"
        job=OwnedBrowserWorkerJob();child=None;deadline=time.monotonic()+timeout
        try:
            with (stage/"comfy.log").open("xb") as log:
                child=subprocess.Popen(argv,cwd=str(Path(n["main"]).parent),env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW)
                job.assign_new_child(child)
                def guard():
                    if cancelled():raise InterruptedError("Neural generation cancelled")
                    if time.monotonic()>=deadline:raise TimeoutError("Neural generation timed out")
                    if child.poll() is not None:raise ValueError("Isolated ComfyUI exited")
                    if (stage/"comfy.log").stat().st_size>8_000_000:raise ValueError("Diagnostic log limit exceeded")
                while True:
                    guard()
                    if listener_pid(port)==child.pid:break
                    time.sleep(.5)
                # Never retry POST after ambiguous response.
                receipt=api(port,child,"/prompt",{"prompt":workflow(s)})
                pid=receipt.get("prompt_id")
                if not isinstance(pid,str) or not re.fullmatch(r"[0-9a-fA-F-]{36}",pid):raise ValueError("ComfyUI submission not confirmed")
                low=0
                while True:
                    guard()
                    history=api(port,child,"/history/"+pid)
                    rec=history.get(pid,{})
                    status=rec.get("status",{})
                    if status.get("status_str")=="error":raise ValueError("Stable Audio generation failed")
                    if status.get("completed") is True and status.get("status_str")=="success":break
                    # Soft reserve plus sustained critical pressure guard; no hard quota.
                    low=low+1 if gpu()["free_mib"]<1024 else 0
                    if low>=3:raise ValueError("GPU memory pressure; owned generation stopped")
                    time.sleep(1)
                saved=rec.get("outputs",{}).get("20",{})
                files=[x for arr in saved.values() if isinstance(arr,list) for x in arr if isinstance(x,dict) and x.get("filename")]
                if len(files)!=1:raise ValueError("Expected one generated audio file")
                f=files[0];name=f["filename"]
                if Path(name).name!=name or f.get("subfolder","")!="" or Path(name).suffix.lower() not in {".wav",".flac"} or f.get("type")!="output":raise ValueError("Unexpected audio output path")
                source=out/name;no_links(source);paths.check(str(source))
                if not source.is_file() or not 0<source.stat().st_size<=32_000_000:raise ValueError("Audio output invalid")
                dest=stage/"result.wav"
                args=[value["exe"],"-hide_banner","-nostdin","-loglevel","error","-protocol_whitelist","file","-f",Path(name).suffix[1:].lower(),"-i",str(source),"-t",str(s["duration_s"]),"-ar","44100","-ac","2","-c:a","pcm_s16le","-n",str(dest)]
                result=execute_grant({"argv":args,"cwd":str(stage),"sha256":executable_hash(value["exe"])},paths,30)
                if not result["ok"]:raise ValueError("Generated audio conversion failed")
                with wave.open(str(dest),"rb") as w:
                    duration=w.getnframes()/w.getframerate()
                    if not .5<=duration<=s["duration_s"]+.05:raise ValueError("Invalid generated duration")
                    data=w.readframes(w.getnframes())
                    if not data or not any(data):raise ValueError("Silent generated audio")
                return {"ok":True,"path":str(dest),"engine":"Stable Audio Open 1.0 / ComfyUI","duration_s":duration,"sample_rate":44100,"channels":2,"seed":s["seed"],"bytes":dest.stat().st_size}
        except InterruptedError:return {"ok":False,"cancelled":True,"error":"Owned generation cancelled"}
        except TimeoutError:return {"ok":False,"timed_out":True,"error":"Owned generation timed out"}
        except (OSError,ValueError,RuntimeError,InstallError,subprocess.SubprocessError,wave.Error) as exc:
            return {"ok":False,"error":str(exc)[:400],"diagnostic_path":str(stage/"comfy.log")}
        finally:
            job.close()
            if child is not None:
                if child.poll() is None:
                    try:child.wait(timeout=5)
                    except subprocess.TimeoutExpired:child.kill()
                child.wait(timeout=10)

class SfxJournal(Journal):
    def __init__(self,config):
        super().__init__(config);self.root=self.config.with_name(self.config.name+".sfx-jobs")
    def authorized(self):
        current=read(self.config)
        if "sfx" not in current["enabled_modules"] or not current["permissions"].get("sfx",{}).get("neural"):raise ValueError("Neural audio not enrolled")
        return current["permissions"]
    def start_audio(self,job_id,prompt,negative,duration_s,seed,steps,timeout_s):
        return self.reserve(job_id,"neural",timeout_s,spec(prompt,negative,duration_s,seed,steps))
    def validate_submission(self,command_id,extra,permissions):
        if command_id!="neural" or not isinstance(extra,dict):raise ValueError("Invalid neural job")
        spec(**extra)
        validate_neural(permissions["sfx"]["neural"],True)
    def execute_request(self,request,cancelled):
        perms=self.authorized()
        if digest(perms)!=request["permission_sha256"]:return {"ok":False,"cancelled":True,"not_submitted":True}
        self.validate_submission(request["command_id"],request["spec"],perms)
        try:return generate(self.config,perms["sfx"],request["spec"],request["timeout_s"],cancelled)
        except (OSError,ValueError,InstallError,subprocess.SubprocessError) as exc:return {"ok":False,"error":str(exc)[:400]}
    def result(self,job_id):
        folder,request=self.request(job_id)
        if digest(self.authorized())!=request["permission_sha256"]:raise ValueError("Original permissions changed")
        status=self.status(job_id);path=self.directory(job_id)/"result.json"
        if path.exists():return {**status,"result":get_json(path)}
        return status

def register(server,config,settings):
    initial=settings["permissions"].get("sfx",{})
    def call(action,**kwargs):
        try:
            current=read(config)
            if "sfx" not in current["enabled_modules"] or current["permissions"].get("sfx")!=initial:raise ValueError("SFX permissions changed; reconnect")
            j=SfxJournal(config);j.authorized()
            if action=="diagnostic":
                validate_neural(initial["neural"],True)
                return {"ok":True,"gpu":gpu(),"runner_alive":j.runner_alive(),"model_files_present":True,"live_generation_verified":False}
            return getattr(j,action)(**kwargs)
        except (OSError,ValueError,RuntimeError,InstallError,subprocess.SubprocessError) as exc:return {"ok":False,"error":str(exc)}
    @server.tool()
    def sfx_neural_status()->dict:
        """Check locally enrolled model files, GPU and runner without launching ComfyUI."""
        return call("diagnostic")
    @server.tool()
    def sfx_neural_start(job_id:str,prompt:str,duration_s:float=3,negative:str="",seed:int=42,steps:int=25,timeout_s:int=900)->dict:
        """Queue text-to-sound generation on the explicitly enrolled Stable Audio runtime."""
        return call("start_audio",job_id=job_id,prompt=prompt,negative=negative,duration_s=duration_s,seed=seed,steps=steps,timeout_s=timeout_s)
    @server.tool()
    def sfx_job_status(job_id:str)->dict:return call("status",job_id=job_id)
    @server.tool()
    def sfx_job_result(job_id:str)->dict:return call("result",job_id=job_id)
    @server.tool()
    def sfx_job_cancel(job_id:str)->dict:return call("cancel",job_id=job_id)
    @server.tool()
    def sfx_jobs(limit:int=50)->dict:return call("list",limit=limit)
