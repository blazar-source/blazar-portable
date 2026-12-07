"""Managed RPP generation and revision-safe preview mix; no live DAW writes.

Only projects created by this adapter are accepted for revision/mix. Native
REAPER rendering is a separate acceptance gate. FFmpeg preview is not a
REAPER render and intentionally has no third-party plugin execution.
"""
from __future__ import annotations
import hashlib
import io
import json
import math
import os
from pathlib import Path
import tempfile
import threading
import wave

from installers.safe_files import no_links, InstallError
from .settings import read
from .files_terminal import policy, executable_hash, execute_grant

MAX_TRACKS=8
MAX_AUDIO=16*1024*1024
MAX_TOTAL=64*1024*1024
MAX_SECONDS=60
TOOLS=("reaper_project_create","reaper_project_inspect","reaper_project_mix","reaper_project_preview_mix")

def validate_editor(value):
    if not isinstance(value,dict) or set(value)!={"exe","root","ffmpeg"}:
        raise ValueError("Select REAPER executable, project folder and FFmpeg")
    for key,name in (("exe","reaper.exe"),("ffmpeg","ffmpeg.exe"),("root",None)):
        raw=value[key]
        if not isinstance(raw,str) or not raw or len(raw)>1024 or not Path(raw).is_absolute() or ".." in Path(raw).parts or raw.startswith(("\\\\","//")):
            raise ValueError("Explicit absolute local project paths required")
        if name and Path(raw).name.casefold()!=name:raise ValueError("Select "+name)
    return value

def preflight(config,value):
    validate_editor(value)
    for key in ("exe","ffmpeg"):
        path=Path(value[key]);no_links(path)
        if not path.is_file() or path.stat().st_nlink!=1:raise ValueError("Audio dependency unavailable")
    return policy(config,[value["root"]])

def raw_file(paths,raw,limit):
    path,root=paths._candidate(raw)
    if path==root.path:raise ValueError("Expected file")
    with paths._directory(path.parent,root) as parent:
        return paths._read_at(parent,path.name,limit)

def sha(raw):return hashlib.sha256(raw).hexdigest()
def number(value,low,high):
    if type(value) not in (int,float) or not math.isfinite(value) or not low<=value<=high:
        raise ValueError("Numeric value outside permitted bounds")
    return float(value)

def label(value):
    if not isinstance(value,str) or not 1<=len(value)<=64 or any(ord(c)<32 or c in '\\"<>' for c in value):
        raise ValueError("Invalid track name")
    return value

def wav_info(raw):
    with wave.open(io.BytesIO(raw),"rb") as w:
        channels=w.getnchannels();rate=w.getframerate();width=w.getsampwidth();frames=w.getnframes()
        if channels not in (1,2) or width not in (1,2,3,4) or not 8000<=rate<=96000 or not 0<frames<=rate*MAX_SECONDS or w.getcomptype()!="NONE":
            raise ValueError("Use mono/stereo PCM WAV, 1..60 seconds")
        if len(w.readframes(frames))!=frames*width*channels:raise ValueError("Truncated WAV")
        return {"duration_s":frames/rate,"channels":channels,"sample_rate":rate}

def normalize_track(row,info):
    allowed={"name","position_s","offset_s","length_s","gain_db","pan","mute","fade_in_s","fade_out_s"}
    if not isinstance(row,dict) or set(row)-allowed:raise ValueError("Unknown track fields")
    offset=number(row.get("offset_s",0),0,info["duration_s"])
    length=number(row.get("length_s",info["duration_s"]-offset),.01,MAX_SECONDS)
    position=number(row.get("position_s",0),0,MAX_SECONDS)
    if offset+length>info["duration_s"]+1e-7 or position+length>MAX_SECONDS+1e-7:
        raise ValueError("Track trim or position exceeds audio/timeline")
    fade_in=number(row.get("fade_in_s",0),0,length)
    fade_out=number(row.get("fade_out_s",0),0,length)
    if fade_in+fade_out>length+1e-7:raise ValueError("Overlapping fades denied")
    mute=row.get("mute",False)
    if type(mute) is not bool:raise ValueError("Mute must be boolean")
    return {"name":label(row.get("name","Track")),"position_s":position,"offset_s":offset,
        "length_s":length,"gain_db":number(row.get("gain_db",0),-60,12),
        "pan":number(row.get("pan",0),-1,1),"mute":mute,"fade_in_s":fade_in,"fade_out_s":fade_out}

def rpp(tracks):
    # Native RPP syntax, fixed structural tokens and relative copied media.
    lines=['<REAPER_PROJECT 0.1 "7.0/win64" 0','  TEMPO 120 4 4',
        '  SAMPLERATE 48000 1 0','  RENDER_FILE ""','  RENDER_PATTERN "mix"',
        '  RENDER_FMT 48000 2 0','  RENDER_RANGE 1 0 0 0 0',
        '  RENDER_STEMS 0','  RENDER_ADDTOPROJ 0','  <RENDER_CFG','    ZXZhdxgAAA==','  >',
        '  MASTER_VOLUME 1 0 -1 -1 1','  PANLAW 1']
    for i,row in enumerate(tracks,1):
        vol=10**(row["gain_db"]/20)
        lines += ["  <TRACK",f'    NAME "{row["name"]}"',
            f'    VOLPAN {vol:.9f} {row["pan"]:.9f} -1 -1 1',
            f'    MUTESOLO {int(row["mute"])} 0 0','    NCHAN 2','    MAINSEND 1 0',
            '    <ITEM',f'      POSITION {row["position_s"]:.9f}',
            f'      LENGTH {row["length_s"]:.9f}','      LOOP 0',
            f'      FADEIN 1 {row["fade_in_s"]:.9f} 0 1 0 0 0',
            f'      FADEOUT 1 {row["fade_out_s"]:.9f} 0 1 0 0 0',
            f'      SOFFS {row["offset_s"]:.9f}','      VOLPAN 1 0 1 -1',
            '      PLAYRATE 1 1 0 -1 0 0.0025','      <SOURCE WAVE',
            f'        FILE "track-{i:02d}.wav"','      >','    >','  >']
    return ("\n".join(lines+[">"])+"\n").encode("utf-8")

def write_new(path,data):
    with path.open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def publish(root,tracks,media):
    folder=Path(tempfile.mkdtemp(prefix="blazar-reaper-",dir=root))
    no_links(folder)
    entries=[]
    for i,(row,raw) in enumerate(zip(tracks,media),1):
        name=f"track-{i:02d}.wav"
        write_new(folder/name,raw)
        entries.append({"mix":row,"file":name,"sha256":sha(raw),"audio":wav_info(raw)})
    project=rpp(tracks)
    write_new(folder/"project.rpp",project)
    receipt={"version":1,"project_sha256":sha(project),"tracks":entries}
    write_new(folder/"project.json",json.dumps(receipt,ensure_ascii=True,sort_keys=True).encode())
    return {"ok":True,"project_path":str(folder/"project.rpp"),"track_count":len(tracks),"duration_s":max(t["position_s"]+t["length_s"] for t in tracks)}

def read_project(paths,raw):
    path=paths.check(raw)
    if path.name!="project.rpp" or not path.parent.name.startswith("blazar-reaper-"):
        raise ValueError("Only managed Portable RPP projects are supported")
    receipt=json.loads(raw_file(paths,str(path.parent/"project.json"),65536))
    if not isinstance(receipt,dict) or set(receipt)!={"version","project_sha256","tracks"} or receipt["version"]!=1:
        raise ValueError("Invalid project receipt")
    entries=receipt["tracks"]
    if not isinstance(entries,list) or not 1<=len(entries)<=MAX_TRACKS:raise ValueError("Invalid track count")
    tracks=[];media=[];total=0
    for i,row in enumerate(entries,1):
        if not isinstance(row,dict) or set(row)!={"mix","file","sha256","audio"} or row["file"]!=f"track-{i:02d}.wav":
            raise ValueError("Invalid managed media receipt")
        data=raw_file(paths,str(path.parent/row["file"]),MAX_AUDIO)
        total+=len(data)
        if total>MAX_TOTAL or sha(data)!=row["sha256"]:raise ValueError("Managed audio changed or exceeds limit")
        info=wav_info(data)
        if info!=row["audio"]:raise ValueError("Managed audio metadata changed")
        tracks.append(normalize_track(row["mix"],info));media.append(data)
    actual=raw_file(paths,str(path),65536)
    if sha(actual)!=receipt["project_sha256"] or actual!=rpp(tracks):
        raise ValueError("RPP modified outside Portable; preserve it and create a new managed project")
    return path,tracks,media

def filter_graph(tracks):
    filters=[]
    for i,row in enumerate(tracks):
        length=row["length_s"];offset=row["offset_s"];gain=0 if row["mute"] else 10**(row["gain_db"]/20)
        pan=row["pan"]
        # Balance law for stereo preview; not a bit-identical REAPER pan-law implementation.
        l=1-max(0,pan);r=1+min(0,pan)
        chain=f"[{i}:a]atrim=start={offset:.9f}:duration={length:.9f},asetpts=PTS-STARTPTS,aformat=sample_rates=48000:channel_layouts=stereo"
        chain+=f",volume={gain:.9f},pan=stereo|c0={l:.9f}*c0|c1={r:.9f}*c1"
        if row["fade_in_s"]:chain+=f',afade=t=in:d={row["fade_in_s"]:.9f}'
        if row["fade_out_s"]:chain+=f',afade=t=out:st={length-row["fade_out_s"]:.9f}:d={row["fade_out_s"]:.9f}'
        chain+=f',adelay={int(round(row["position_s"]*48000))}S:all=1[a{i}]'
        filters.append(chain)
    filters.append("".join(f"[a{i}]" for i in range(len(tracks)))+f"amix=inputs={len(tracks)}:duration=longest:normalize=0[out]")
    return ";".join(filters)

class Runtime:
    def __init__(self,config,settings):
        self.config=config;self.enrolled=settings["permissions"].get("reaper",{}).get("editor")
        self.lock=threading.RLock();self.paths=None;self.digests=None
    def access(self):
        if self.config is None or not self.enrolled:raise ValueError("REAPER project editor not enrolled")
        current=read(self.config)
        if "reaper" not in current["enabled_modules"] or current["permissions"].get("reaper",{}).get("editor")!=self.enrolled:
            raise ValueError("REAPER editor disabled or permissions changed; reconnect")
        if self.paths is None:
            self.paths=preflight(self.config,self.enrolled)
            self.digests={k:executable_hash(self.enrolled[k]) for k in ("exe","ffmpeg")}
        elif self.digests!={k:executable_hash(self.enrolled[k]) for k in ("exe","ffmpeg")}:
            raise ValueError("Enrolled executable changed; reconnect after review")
        return self.paths.check(self.enrolled["root"])
    def call(self,op,**kwargs):
        try:
            with self.lock:
                root=self.access()
                if op=="create":
                    rows=kwargs["tracks"]
                    if not isinstance(rows,list) or not 1<=len(rows)<=MAX_TRACKS:raise ValueError("Choose 1..8 WAV tracks")
                    tracks=[];media=[];total=0
                    for row in rows:
                        if not isinstance(row,dict) or "source" not in row:raise ValueError("Source WAV path required")
                        if Path(row["source"]).suffix.lower()!=".wav":raise ValueError("Only WAV input supported")
                        raw=raw_file(self.paths,row["source"],MAX_AUDIO)
                        total+=len(raw)
                        if total>MAX_TOTAL:raise ValueError("Total audio exceeds 64 MiB")
                        tracks.append(normalize_track({k:v for k,v in row.items() if k!="source"},wav_info(raw)));media.append(raw)
                    return publish(root,tracks,media)
                path,tracks,media=read_project(self.paths,kwargs["project_path"])
                if op=="inspect":
                    return {"ok":True,"project_path":str(path),"tracks":[{"index":i,**row,"audio":wav_info(raw)} for i,(row,raw) in enumerate(zip(tracks,media))],"native_render_verified":False}
                if op=="mix":
                    changes=kwargs["changes"]
                    if not isinstance(changes,list) or not 1<=len(changes)<=MAX_TRACKS:raise ValueError("Choose 1..8 track changes")
                    seen=set()
                    for change in changes:
                        if not isinstance(change,dict) or type(change.get("index")) is not int:raise ValueError("Track index required")
                        i=change["index"]
                        if not 0<=i<len(tracks) or i in seen:raise ValueError("Unknown or duplicate track index")
                        seen.add(i)
                        tracks[i]=normalize_track({**tracks[i],**{k:v for k,v in change.items() if k!="index"}},wav_info(media[i]))
                    return publish(root,tracks,media)
                if op=="preview":
                    # Rebuild a fresh copy of verified bytes for external processing.
                    stage=Path(tempfile.mkdtemp(prefix="blazar-reaper-preview-",dir=root));no_links(stage)
                    argv=[self.enrolled["ffmpeg"],"-hide_banner","-nostdin","-loglevel","error"]
                    for i,raw in enumerate(media):
                        f=stage/f"track-{i:02d}.wav";write_new(f,raw)
                        argv+=["-protocol_whitelist","file","-f","wav","-i",str(f)]
                    output=stage/"preview.wav"
                    argv+=["-filter_complex_threads","1","-filter_complex",filter_graph(tracks),"-map","[out]","-t","60","-c:a","pcm_s16le","-n",str(output)]
                    result=execute_grant({"argv":argv,"cwd":str(stage),"sha256":self.digests["ffmpeg"]},self.paths,30)
                    if not result["ok"]:raise ValueError("FFmpeg preview failed or timed out")
                    info=wav_info(raw_file(self.paths,str(output),MAX_AUDIO))
                    return {"ok":True,"path":str(output),"engine":"FFmpeg preview (not native REAPER render)",**info}
                raise ValueError("Unknown REAPER project operation")
        except (OSError,ValueError,RuntimeError,TypeError,InstallError,wave.Error,EOFError) as exc:
            return {"ok":False,"error":str(exc)}

def register(server,config,settings):
    rt=Runtime(config,settings)
    @server.tool()
    def reaper_project_create(tracks:list[dict])->dict:
        """Create a new native RPP project with copied PCM WAV sources and typed track mix settings."""
        return rt.call("create",tracks=tracks)
    @server.tool()
    def reaper_project_inspect(project_path:str)->dict:
        """Inspect a verified Portable-created RPP and its copied media."""
        return rt.call("inspect",project_path=project_path)
    @server.tool()
    def reaper_project_mix(project_path:str,changes:list[dict])->dict:
        """Create a new RPP revision with track index, gain, pan, mute, trim, position or fades; never overwrite source."""
        return rt.call("mix",project_path=project_path,changes=changes)
    @server.tool()
    def reaper_project_preview_mix(project_path:str)->dict:
        """Render a bounded stereo PCM preview with FFmpeg, not the native REAPER engine or plugin chain."""
        return rt.call("preview",project_path=project_path)
