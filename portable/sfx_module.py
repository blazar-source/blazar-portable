"""Local audio processing and procedural effects; not neural Stable Audio generation."""
from __future__ import annotations
import json
import math
import os
from pathlib import Path
import tempfile
import threading
import wave
import random
import struct
from .settings import read
from .files_terminal import policy, executable_hash, execute_grant
from installers.safe_files import no_links, InstallError

from .sfx_neural import TOOLS as NEURAL_TOOLS
TOOLS=("sfx_status","sfx_generate_procedural","sfx_process","sfx_info",*NEURAL_TOOLS)
SUFFIXES={".wav",".flac",".mp3",".ogg",".aac"}

def validate_config(value):
    if not isinstance(value,dict) or not {"exe","root"}.issubset(value) or set(value)-{"exe","root","neural"}:
        raise ValueError("Select FFmpeg and audio workspace")
    if "neural" in value:
        from .sfx_neural import validate_neural
        validate_neural(value["neural"])
    for key in ("exe","root"):
        raw=value[key]
        if not isinstance(raw,str) or not raw or len(raw)>1024 or not Path(raw).is_absolute() or ".." in Path(raw).parts:
            raise ValueError("Absolute local paths required")
    if Path(value["exe"]).name.casefold()!="ffmpeg.exe":
        raise ValueError("Select ffmpeg.exe")

def preflight(config,value):
    validate_config(value)
    exe=Path(value["exe"]);no_links(exe)
    if not exe.is_file():raise ValueError("FFmpeg missing")
    if "neural" in value:
        from .sfx_neural import validate_neural
        validate_neural(value["neural"],True)
    return policy(config,[value["root"]])

def synthesize(path,kind,duration,seed):
    if kind not in {"tone","wind","impact"} or type(duration) not in (int,float) or not math.isfinite(duration) or not .1<=duration<=10 or type(seed) is not int or not 0<=seed<=2**32-1:
        raise ValueError("Unsupported procedural effect parameters")
    sample_rate=24000
    count=int(sample_rate*duration)
    rng=random.Random(seed)
    low=0.0
    data=bytearray()
    for i in range(count):
        t=i/sample_rate
        fade=min(1,t/.02,(duration-t)/.04)
        if kind=="tone":v=math.sin(2*math.pi*440*t)*.35
        elif kind=="wind":
            low=.97*low+.03*rng.uniform(-1,1)
            v=low*2
        else:v=(.6*rng.uniform(-1,1)+.4*math.sin(2*math.pi*85*t))*math.exp(-t*8)
        data.extend(struct.pack("<h",int(max(-1,min(1,v*fade))*28000)))
    with path.open("xb") as f:
        with wave.open(f,"wb") as out:
            out.setparams((1,2,sample_rate,count,"NONE","not compressed"))
            out.writeframes(data)

class Runtime:
    def __init__(self,config,settings):
        self.config=config;self.enrolled=settings["permissions"].get("sfx")
        self.paths=None;self.digest=None;self.lock=threading.Lock()
    def access(self):
        if self.config is None or not self.enrolled:raise ValueError("SFX not configured")
        current=read(self.config)
        if "sfx" not in current["enabled_modules"] or current["permissions"].get("sfx")!=self.enrolled:
            raise ValueError("SFX disabled or permissions changed; reconnect")
        if self.paths is None:
            self.paths=preflight(self.config,self.enrolled)
            self.digest=executable_hash(self.enrolled["exe"])
        root=self.paths.check(self.enrolled["root"])
        return root
    def ffmpeg(self,argv,root):
        grant={"argv":[self.enrolled["exe"],*argv],"cwd":str(root),"sha256":self.digest}
        result=execute_grant(grant,self.paths,30)
        if not result["ok"]:raise ValueError("FFmpeg failed or timed out")
        return result
    def source(self,path):
        source=self.paths.check(path)
        if source.suffix.lower() not in SUFFIXES or not source.is_file() or source.stat().st_size>100*1024*1024:
            raise ValueError("Existing bounded audio file required")
        return source
    def output(self,root,suffix):
        return Path(tempfile.mkdtemp(prefix="blazar-audio-",dir=root))/("result"+suffix)
    def call(self,action,**kwargs):
        try:
            with self.lock:
                root=self.access()
                if action=="status":
                    r=self.ffmpeg(["-version"],root)
                    return {"ok":True,"version":r["stdout"].splitlines()[0],"neural_generation":bool(self.enrolled.get("neural"))}
                if action=="generate":
                    dst=self.output(root,".wav")
                    synthesize(dst,kwargs["kind"],kwargs["duration_s"],kwargs["seed"])
                elif action=="info":
                    source=self.source(kwargs["path"])
                    if source.suffix.lower()!=".wav":raise ValueError("WAV metadata only in this alpha")
                    with wave.open(str(source),"rb") as f:
                        return {"ok":True,"sample_rate":f.getframerate(),"channels":f.getnchannels(),"duration_s":f.getnframes()/f.getframerate()}
                elif action=="process":
                    src=self.source(kwargs["path"])
                    operation=kwargs["operation"]
                    if operation not in {"normalize","measure_loudness","fade_in","convert_wav","convert_mp3"}:
                        raise ValueError("Unknown fixed audio operation")
                    # Disable network/playlist protocols and force known input demuxer.
                    demux={".wav":"wav",".flac":"flac",".mp3":"mp3",".ogg":"ogg",".aac":"aac"}[src.suffix.lower()]
                    args=["-hide_banner","-nostdin","-protocol_whitelist","file","-f",demux,"-i",str(src),"-vn","-sn","-dn","-t","60"]
                    if operation=="measure_loudness":
                        r=self.ffmpeg(args+["-af","loudnorm=I=-16:TP=-1.5:LRA=11:print_format=json","-f","null","-"],root)
                        txt=r["stderr"];begin=txt.rfind("{");end=txt.rfind("}")
                        if begin<0 or end<begin:raise ValueError("Loudness result unavailable")
                        return {"ok":True,"measurement":json.loads(txt[begin:end+1]),"max_seconds":60}
                    dst=self.output(root,".mp3" if operation=="convert_mp3" else ".wav")
                    if operation=="normalize":args+=["-af","loudnorm=I=-16:TP=-1.5:LRA=11"]
                    if operation=="fade_in":args+=["-af","afade=t=in:d=0.25"]
                    args+=["-ar","48000","-ac","2","-c:a","libmp3lame" if dst.suffix==".mp3" else "pcm_s16le","-n",str(dst)]
                    self.ffmpeg(args,root)
                else:raise ValueError("Invalid audio operation")
                no_links(dst)
                if not dst.is_file() or dst.stat().st_size==0:raise ValueError("Audio output missing")
                return {"ok":True,"path":str(dst),"bytes":dst.stat().st_size}
        except (OSError,ValueError,RuntimeError,InstallError,wave.Error) as exc:
            return {"ok":False,"error":str(exc)}

def register(server,config,settings):
    runtime=Runtime(config,settings)
    from .sfx_neural import register as register_neural
    register_neural(server,config,settings)
    @server.tool()
    def sfx_status()->dict:
        """Check installed FFmpeg. Neural generation is not enabled."""
        return runtime.call("status")
    @server.tool()
    def sfx_generate_procedural(kind:str="impact",duration_s:float=1.0,seed:int=42)->dict:
        """Create a procedural tone, wind or impact WAV, not a text-to-audio AI model."""
        return runtime.call("generate",kind=kind,duration_s=duration_s,seed=seed)
    @server.tool()
    def sfx_process(path:str,operation:str)->dict:
        """Measure or process up to 60 seconds into a new audio file; never replace source."""
        return runtime.call("process",path=path,operation=operation)
    @server.tool()
    def sfx_info(path:str)->dict:
        """Read bounded WAV metadata in the enrolled audio workspace."""
        return runtime.call("info",path=path)
