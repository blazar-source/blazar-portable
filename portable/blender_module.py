"""Windows local Blender adapter, fixed bpy operations, no arbitrary script input."""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from .settings import read
from .files_terminal import policy, executable_hash
from installers.safe_files import no_links, InstallError
from agents.windows.browser_job import OwnedBrowserWorkerJob

TOOLS=("blender_status","blender_create_primitive","blender_asset_inspect","blender_render","blender_export","blender_create_scene","blender_animate","blender_devices","blender_render_frames","blender_job_start","blender_job_status","blender_job_result","blender_job_cancel","blender_jobs","blender_run_script")
# Constant code; all model data is structured, never interpolated into Python.
RUNNER=r"""
import bpy, json, os, math
from mathutils import Vector
s=json.loads(os.environ.pop("BLAZAR_BLEND_SPEC"))
op=s["op"]
def add_primitive(kind):
    fn={"cube":bpy.ops.mesh.primitive_cube_add,"sphere":bpy.ops.mesh.primitive_uv_sphere_add,
        "cylinder":bpy.ops.mesh.primitive_cylinder_add,"cone":bpy.ops.mesh.primitive_cone_add,
        "plane":bpy.ops.mesh.primitive_plane_add,"torus":bpy.ops.mesh.primitive_torus_add}[kind]
    fn()
    return bpy.context.object
def setup_render(scene):
    if not scene.camera:
        bpy.ops.object.camera_add(location=(4,-6,4))
        camera=bpy.context.object
        camera.rotation_euler=(Vector((0,0,0))-camera.location).to_track_quat("-Z","Y").to_euler()
        scene.camera=camera
    if not any(o.type=="LIGHT" for o in scene.objects):
        bpy.ops.object.light_add(type="AREA",location=(3,-4,5))
        light=bpy.context.object
        light.data.energy=1000
        light.data.shape="DISK"
        light.data.size=5
    if scene.world is None:
        scene.world=bpy.data.worlds.new("Portable World")
    scene.render.engine="CYCLES"
    scene.cycles.device="CPU"
    mode=s.get("device","CPU")
    if mode!="CPU":
        prefs=bpy.context.preferences.addons["cycles"].preferences
        prefs.compute_device_type=mode
        prefs.refresh_devices()
        devices=[d for d in prefs.devices if d.type==mode]
        if not devices:raise RuntimeError("Requested GPU backend has no devices")
        for d in prefs.devices:d.use=(d.type==mode)
        scene.cycles.device="GPU"
    scene.cycles.samples=8
    scene.render.resolution_x=s["size"];scene.render.resolution_y=s["size"]
    scene.render.resolution_percentage=100
    scene.render.image_settings.file_format="PNG"
    scene.render.threads_mode="FIXED";scene.render.threads=2

extra={}
if op=="devices":
    prefs=bpy.context.preferences.addons["cycles"].preferences
    available=[]
    for mode in ("CUDA","OPTIX","HIP","ONEAPI"):
        try:
            prefs.compute_device_type=mode
            prefs.refresh_devices()
            available.extend({"backend":mode,"name":d.name} for d in prefs.devices if d.type==mode)
        except Exception:
            pass
    extra["devices"]=available
elif op=="scene":
    bpy.ops.wm.read_factory_settings(use_empty=True)
    for row in s["objects"]:
        obj=add_primitive(row["kind"])
        obj.name=row["name"]
        obj.location=row["location"]
        obj.rotation_euler=tuple(math.radians(a) for a in row["rotation"])
        obj.scale=row["scale"]
        material=bpy.data.materials.new(row["name"]+" material")
        material.diffuse_color=(*row["color"],1)
        material.use_nodes=True
        material.node_tree.nodes.get("Principled BSDF").inputs["Base Color"].default_value=(*row["color"],1)
        obj.data.materials.append(material)
    bpy.ops.wm.save_as_mainfile(filepath=s["output"])
elif op=="animate":
    scene=bpy.context.scene
    obj=scene.objects.get(s["object_name"])
    if obj is None:raise ValueError("Object not found")
    for row in s["keyframes"]:
        obj.location=row["location"]
        obj.rotation_euler=tuple(math.radians(a) for a in row["rotation"])
        obj.keyframe_insert(data_path="location",frame=row["frame"])
        obj.keyframe_insert(data_path="rotation_euler",frame=row["frame"])
    scene.frame_start=s["keyframes"][0]["frame"]
    scene.frame_end=s["keyframes"][-1]["frame"]
    scene.render.fps=s["fps"]
    scene.frame_set(scene.frame_start)
    bpy.ops.wm.save_as_mainfile(filepath=s["output"])
elif op=="create":
    bpy.ops.wm.read_factory_settings(use_empty=True)
    kind=s["kind"]
    fn={"cube":bpy.ops.mesh.primitive_cube_add,"sphere":bpy.ops.mesh.primitive_uv_sphere_add,
        "cylinder":bpy.ops.mesh.primitive_cylinder_add,"cone":bpy.ops.mesh.primitive_cone_add}[kind]
    fn()
    obj=bpy.context.object
    obj.name="Portable "+kind
    bpy.ops.wm.save_as_mainfile(filepath=s["output"])
elif op in ("render","frames"):
    scene=bpy.context.scene
    setup_render(scene)
    if op=="render":
        scene.render.filepath=s["output"]
        bpy.ops.render.render(write_still=True)
    else:
        for frame in s["frames"]:
            scene.frame_set(frame)
            scene.render.filepath=os.path.join(s["output"],f"frame-{frame:04d}.png")
            bpy.ops.render.render(write_still=True)
    extra["render_device"]=scene.cycles.device
    extra["backend"]=s.get("device","CPU")
elif op=="export":
    bpy.ops.export_scene.gltf(filepath=s["output"],export_format="GLB")
elif op!="inspect":
    raise ValueError("unknown operation")
objects=[{"name":o.name[:160],"type":o.type,"vertices":len(o.data.vertices) if o.type=="MESH" else None}
         for o in list(bpy.context.scene.objects)[:200]]
print("BLAZAR_BLEND_RESULT="+json.dumps({"version":bpy.app.version_string,"objects":objects,
    "object_count":len(bpy.context.scene.objects),"frame_start":bpy.context.scene.frame_start,
    "frame_end":bpy.context.scene.frame_end,**extra},ensure_ascii=True),flush=True)
"""

def validate_config(value):
    if not isinstance(value,dict) or not {"exe","root"}.issubset(value) or set(value)-{"exe","root","allow_gpu","scripts"}:
        raise ValueError("Choose Blender executable and project folder")
    if type(value.get("allow_gpu",False)) is not bool:raise ValueError("Invalid GPU permission")
    from .blender_jobs import validate_scripts
    validate_scripts(value.get("scripts",[]))
    for key in ("exe","root"):
        raw=value[key]
        if not isinstance(raw,str) or not raw or len(raw)>1024 or not Path(raw).is_absolute() or ".." in Path(raw).parts:
            raise ValueError("Absolute local Blender paths required")
    if Path(value["exe"]).name.casefold()!="blender.exe":
        raise ValueError("Select blender.exe")

def preflight(config,value):
    validate_config(value)
    exe=Path(value["exe"])
    no_links(exe)
    if not exe.is_file():
        raise ValueError("Blender executable not found")
    return policy(config,[value["root"]])

def execute(exe,argv,spec,cwd,timeout,*,cancel=None,script_output=None):
    env={k:v for k,v in os.environ.items() if k.casefold() in {
        "systemroot","windir","systemdrive","temp","tmp","userprofile","localappdata","appdata","programfiles","programfiles(x86)"}}
    env["BLAZAR_BLEND_SPEC"]=json.dumps(spec,ensure_ascii=True)
    if script_output is not None:env["BLAZAR_OUTPUT_BLEND"]=str(script_output)
    if cancel is not None and cancel():raise InterruptedError("Blender cancelled before launch")
    job=OwnedBrowserWorkerJob()
    proc=None
    try:
        with tempfile.TemporaryFile() as log:
            proc=subprocess.Popen([str(exe),*argv],cwd=cwd,env=env,stdin=subprocess.DEVNULL,
                 stdout=log,stderr=subprocess.STDOUT,shell=False,creationflags=subprocess.CREATE_NO_WINDOW)
            job.assign_new_child(proc)
            try:
                deadline=time.monotonic()+timeout
                while proc.poll() is None:
                    if cancel is not None and cancel():
                        raise InterruptedError("Blender cancellation requested")
                    if time.monotonic()>=deadline:raise TimeoutError("Blender operation timed out")
                    if log.seek(0,2)>8_000_000:raise ValueError("Blender diagnostic output limit exceeded")
                    time.sleep(.2)
                code=proc.returncode
            finally:
                job.close()
            log.seek(0,2)
            length=log.tell()
            log.seek(max(0,length-262144))
            text=log.read(262144).decode("utf-8",errors="replace")
        if code!=0:
            raise ValueError("Blender background process failed")
        return text
    finally:
        job.close()
        if proc is not None and proc.poll() is None:
            proc.kill();proc.wait(timeout=5)

def vector(value,low,high):
    if not isinstance(value,list) or len(value)!=3 or any(type(v) not in (int,float) or not math.isfinite(v) or not low<=v<=high for v in value):
        raise ValueError("Invalid bounded XYZ/RGB vector")
    return value

def object_name(value):
    if not isinstance(value,str) or not 1<=len(value)<=48 or any(ord(c)<32 or ord(c)>65535 for c in value):
        raise ValueError("Invalid object name")
    return value

def scene_spec(objects):
    if not isinstance(objects,list) or not 1<=len(objects)<=32:raise ValueError("Choose 1..32 scene objects")
    names=set()
    for row in objects:
        if not isinstance(row,dict) or set(row)!={"name","kind","location","rotation","scale","color"}:
            raise ValueError("Invalid scene object fields")
        name=object_name(row["name"])
        if name in names:raise ValueError("Duplicate object name")
        names.add(name)
        if row["kind"] not in {"cube","sphere","cylinder","cone","plane","torus"}:raise ValueError("Unsupported primitive")
        vector(row["location"],-100,100);vector(row["rotation"],-3600,3600)
        vector(row["scale"],.01,100);vector(row["color"],0,1)
    return objects

def animation_spec(name,keyframes,fps):
    object_name(name)
    if type(fps) is not int or not 1<=fps<=60:raise ValueError("FPS must be 1..60")
    if not isinstance(keyframes,list) or not 2<=len(keyframes)<=32:raise ValueError("Choose 2..32 keyframes")
    previous=0
    for row in keyframes:
        if not isinstance(row,dict) or set(row)!={"frame","location","rotation"}:raise ValueError("Invalid keyframe fields")
        frame=row["frame"]
        if type(frame) is not int or not previous<frame<=1000:raise ValueError("Frames must be strictly increasing, 1..1000")
        previous=frame
        vector(row["location"],-100,100);vector(row["rotation"],-3600,3600)
    return keyframes

class Runtime:
    def __init__(self,config,settings):
        self.config=config
        self.enrolled=settings["permissions"].get("blender")
        self.paths=None
        self.digest=None
        self.lock=threading.Lock()

    def access(self):
        if self.config is None or not self.enrolled:
            raise ValueError("Blender not configured")
        current=read(self.config)
        if "blender" not in current["enabled_modules"] or current["permissions"].get("blender")!=self.enrolled:
            raise ValueError("Blender disabled or permissions changed; reconnect")
        if self.paths is None:
            self.paths=preflight(self.config,self.enrolled)
            self.digest=executable_hash(self.enrolled["exe"])
        elif executable_hash(self.enrolled["exe"])!=self.digest:
            raise ValueError("Blender executable changed; reconnect after local verification")
        root=self.paths.check(self.enrolled["root"])
        return Path(self.enrolled["exe"]),root

    def jobs(self,action,**kwargs):
        try:
            self.access()
            from .blender_jobs import BlenderJournal
            return getattr(BlenderJournal(self.config),action)(**kwargs)
        except (OSError,ValueError,RuntimeError,InstallError,subprocess.SubprocessError) as exc:
            return {"ok":False,"error":str(exc)}

    def call(self,op,project=None,kind=None,size=256,device="CPU",objects=None,object_name=None,keyframes=None,fps=24,frames=None,_cancel=None,_timeout=None,_long=False):
        try:
            with self.lock:
                exe,root=self.access()
                if op=="status":
                    output=execute(exe,["--version"],{},root,15)
                    return {"ok":True,"version":output.splitlines()[0],"root":str(root)}
                spec={"op":op}
                args=["--background","--factory-startup","--disable-autoexec"]
                if op=="create":
                    if kind not in {"cube","sphere","cylinder","cone"}:raise ValueError("Unknown primitive")
                    spec["kind"]=kind
                elif op=="scene":
                    spec["objects"]=scene_spec(objects)
                elif op!="devices":
                    path=self.paths.check(project)
                    if path.suffix.lower()!=".blend" or not path.is_file():raise ValueError("Existing .blend required")
                    args.append(str(path))
                if op=="animate":
                    spec.update(object_name=object_name,keyframes=animation_spec(object_name,keyframes,fps),fps=fps)
                if op in {"render","frames"}:
                    if type(size)!=int or not 64<=size<=(1920 if _long else 512):raise ValueError("Render size outside permitted bounds")
                    if device not in {"CPU","CUDA","OPTIX","HIP","ONEAPI"}:raise ValueError("Unsupported render backend")
                    if device!="CPU" and not self.enrolled.get("allow_gpu",False):raise ValueError("GPU rendering not enrolled")
                    spec.update(device=device,size=size)
                if op=="frames":
                    if not isinstance(frames,list) or not 1<=len(frames)<=(120 if _long else 8) or any(type(x) is not int or not 1<=x<=1000 for x in frames) or len(set(frames))!=len(frames):
                        raise ValueError("Choose 1..8 distinct frames in 1..1000")
                    spec["frames"]=frames
                output=None
                if op in {"create","render","export","scene","animate","frames"}:
                    suffix={"create":".blend","render":".png","export":".glb","scene":".blend","animate":".blend","frames":""}[op]
                    folder=Path(tempfile.mkdtemp(prefix="blazar-output-",dir=root))
                    output=folder if op=="frames" else folder/("result"+suffix)
                    spec.update(output=str(output),size=size)
                args.extend(["--python-exit-code","7","--python-expr",RUNNER])
                text=execute(exe,args,spec,root,_timeout or (180 if op in {"render","frames"} else 60),cancel=_cancel)
                row=next((x for x in reversed(text.splitlines()) if x.startswith("BLAZAR_BLEND_RESULT=")),None)
                if not row:raise ValueError("Blender did not return a result")
                data=json.loads(row.split("=",1)[1])
                if op=="frames":
                    files=[]
                    for frame in frames:
                        file=output/f"frame-{frame:04d}.png"
                        no_links(file)
                        if not file.is_file() or file.stat().st_size==0:raise ValueError("Frame output missing")
                        files.append(str(file))
                    data["frames"]=files
                elif output is not None:
                    no_links(output)
                    if not output.is_file() or not output.stat().st_size:raise ValueError("Blender output missing")
                    data.update(path=str(output),bytes=output.stat().st_size)
                return {"ok":True,**data}
        except InterruptedError:
            return {"ok":False,"cancelled":True,"error":"Blender cancellation requested; partial output may remain"}
        except TimeoutError:
            return {"ok":False,"timed_out":True,"error":"Blender operation timed out; partial output may remain"}
        except (OSError,ValueError,RuntimeError,InstallError,subprocess.SubprocessError) as exc:
            return {"ok":False,"error":str(exc)}

def register(server,config,settings):
    runtime=Runtime(config,settings)
    @server.tool()
    def blender_status()->dict:
        """Check the explicitly enrolled Blender executable."""
        return runtime.call("status")
    @server.tool()
    def blender_create_primitive(kind:str="cube")->dict:
        """Create a new .blend containing a primitive in a unique output folder."""
        return runtime.call("create",kind=kind)
    @server.tool()
    def blender_asset_inspect(project_path:str)->dict:
        """Inspect an enrolled workspace .blend, with automatic scripts disabled."""
        return runtime.call("inspect",project=project_path)
    @server.tool()
    def blender_render(project_path:str,size:int=256,device:str="CPU")->dict:
        """Render new PNG (64..512 px); CPU default, GPU requires owner permission and exact backend."""
        return runtime.call("render",project=project_path,size=size,device=device)
    @server.tool()
    def blender_export(project_path:str)->dict:
        """Export to new GLB without modifying the source .blend."""
        return runtime.call("export",project=project_path)

    @server.tool()
    def blender_create_scene(objects:list[dict])->dict:
        """Create a new scene of up to 32 primitives with XYZ location, rotation degrees, scale and RGB color."""
        return runtime.call("scene",objects=objects)
    @server.tool()
    def blender_animate(project_path:str,object_name:str,keyframes:list[dict],fps:int=24)->dict:
        """Save a new animated project using 2..32 location/rotation keyframes; original remains unchanged."""
        return runtime.call("animate",project=project_path,object_name=object_name,keyframes=keyframes,fps=fps)
    @server.tool()
    def blender_devices()->dict:
        """Detect available Cycles GPU backends without rendering."""
        return runtime.call("devices")
    @server.tool()
    def blender_render_frames(project_path:str,frames:list[int],size:int=256,device:str="CPU")->dict:
        """Render 1..8 frames to separate PNGs; CPU default, GPU opt-in. No source changes."""
        return runtime.call("frames",project=project_path,frames=frames,size=size,device=device)

    @server.tool()
    def blender_job_start(job_id:str,project_path:str,frames:list[int],size:int=512,device:str="CPU",timeout_s:int=900)->dict:
        """Queue 1..120 PNG frames with local runner and stable job ID. CPU default; GPU opt-in."""
        return runtime.jobs("render_start",job_id=job_id,project_path=project_path,frames=frames,size=size,device=device,timeout_s=timeout_s)
    @server.tool()
    def blender_run_script(job_id:str,script_id:str,timeout_s:int=300)->dict:
        """Queue exactly one locally approved hash-pinned bpy script; not arbitrary inline Python."""
        return runtime.jobs("script_start",job_id=job_id,script_id=script_id,timeout_s=timeout_s)
    @server.tool()
    def blender_job_status(job_id:str)->dict:
        """Read durable Blender job status."""
        return runtime.jobs("status",job_id=job_id)
    @server.tool()
    def blender_job_result(job_id:str)->dict:
        """Read final bounded Blender job output receipt."""
        return runtime.jobs("result",job_id=job_id)
    @server.tool()
    def blender_job_cancel(job_id:str)->dict:
        """Request cancellation of an owned Blender job."""
        return runtime.jobs("cancel",job_id=job_id)
    @server.tool()
    def blender_jobs(limit:int=50)->dict:
        """List owned Blender job receipts."""
        return runtime.jobs("list",limit=limit)
