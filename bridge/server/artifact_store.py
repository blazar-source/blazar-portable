"""BLAZAR Artifact Store v1: content-addressed, resumable, cross-host binary transfers.

Runs only inside the private MCP Bridge process on JustHost.  No public endpoint.
The existing Bearer-authenticated Windows and AM02 agent tunnels are used for I/O.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import threading
import time
from contextlib import contextmanager

CHUNK_BYTES = 256 * 1024
MAX_ARTIFACT_BYTES = 2 * 1024**3
MAX_STORE_BYTES = 8 * 1024**3
MAX_TRANSFERS = 20
TRANSFER_TTL = 24 * 3600
STORE_DEFAULT_TTL_DAYS = 7
STORE_MAX_TTL_DAYS = 30
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
TID_RE = re.compile(r"^[0-9a-f]{32}$")
HOSTS = {"windows", "am02"}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def json_atomic(p: Path, obj: dict) -> None:
    tmp = p.with_name("." + p.name + "." + secrets.token_hex(6) + ".tmp")
    try:
        tmp.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, p)
    finally:
        tmp.unlink(missing_ok=True)


def safe_filename(name: str) -> str:
    if not isinstance(name, str) or not 1 <= len(name) <= 180:
        raise ValueError("invalid filename")
    if name.startswith(".") or name[-1] in ". " or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError("filename must be a safe basename")
    return name


class ArtifactStore:
    def __init__(self, root: str | Path, peer_request):
        self.root = Path(root).resolve()
        self.objects = self.root / "objects"
        self.transfers = self.root / "transfers"
        self.tmp = self.root / "temp"
        self._peer = peer_request
        self._local_lock = threading.RLock()
        for p in (self.root, self.objects, self.transfers, self.tmp):
            p.mkdir(parents=True, exist_ok=True)
            os.chmod(p, 0o700)
        self._lock_file = self.root / ".lock"
        self._lock_file.touch(exist_ok=True)
        os.chmod(self._lock_file, 0o600)

    @contextmanager
    def locked(self):
        with self._local_lock:
            with self._lock_file.open("rb") as fd:
                fcntl.flock(fd.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd.fileno(), fcntl.LOCK_UN)

    def _request(self, host: str, path: str, method: str = "GET", body: dict | None = None):
        if host not in HOSTS:
            raise ValueError("unknown host")
        data = self._peer(host, path, method, body)
        if not isinstance(data, dict) or not data.get("ok"):
            raise OSError("peer rejected operation: " + str((data or {}).get("error", "unavailable")))
        return data

    def _transfer(self, tid: str) -> dict:
        if not TID_RE.fullmatch(str(tid)):
            raise ValueError("invalid transfer_id")
        p = self.transfers / (tid + ".json")
        if not p.is_file() or p.is_symlink():
            raise ValueError("transfer not found")
        v = json.loads(p.read_text(encoding="utf-8"))
        if v.get("id") != tid:
            raise ValueError("transfer metadata conflict")
        if time.time() - v.get("created", 0) > TRANSFER_TTL:
            raise ValueError("transfer expired")
        return v

    def _save_transfer(self, x: dict):
        x["updated"] = time.time()
        json_atomic(self.transfers / (x["id"] + ".json"), x)

    def _meta_path(self, sha: str):
        if not SHA_RE.fullmatch(sha):
            raise ValueError("invalid artifact_id")
        return self.objects / (sha + ".json")

    def _obj_path(self, sha: str):
        if not SHA_RE.fullmatch(sha):
            raise ValueError("invalid artifact_id")
        return self.objects / (sha + ".bin")

    def _object_info(self, sha: str):
        meta = self._meta_path(sha)
        obj = self._obj_path(sha)
        if not meta.is_file() or not obj.is_file():
            raise ValueError("artifact not found")
        data = json.loads(meta.read_text(encoding="utf-8"))
        if data.get("id") != sha or data.get("size") != obj.stat().st_size:
            raise ValueError("artifact metadata mismatch")
        if time.time() > data.get("expires", 0):
            raise ValueError("artifact expired")
        return data

    def _quota_bytes(self):
        return sum(p.stat().st_size for directory in (self.objects,self.tmp)
                   for p in directory.iterdir() if p.is_file() and p.suffix in (".bin",".part"))

    def _reserved_import_bytes(self) -> int:
        """Unwritten bytes of pending imports count against the quota."""
        remaining = 0
        for path in self.transfers.glob("*.json"):
            if path.is_symlink():
                raise ValueError("invalid pending transfer metadata")
            item = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(item, dict):
                raise ValueError("invalid pending transfer metadata")
            if item.get("status") != "pending" or item.get("op") != "import":
                continue
            tid = str(item.get("id", ""))
            if not TID_RE.fullmatch(tid) or path.name != tid + ".json":
                raise ValueError("invalid pending transfer metadata")
            size = int(item.get("size", -1))
            if not 0 <= size <= MAX_ARTIFACT_BYTES:
                raise ValueError("invalid pending import size")
            partial = self.tmp / (tid + ".part")
            if not partial.is_file() or partial.is_symlink():
                raise ValueError("pending import partial missing")
            written = partial.stat().st_size
            if written > size:
                raise ValueError("pending import partial exceeds size")
            remaining += size - written
        return remaining

    def _pending_count(self) -> int:
        count=0
        for p in self.transfers.glob("*.json"):
            try:
                x=json.loads(p.read_text(encoding="utf-8"))
                if x.get("status")=="pending":
                    count+=1
            except (OSError, ValueError):
                continue
        return count

    def _new_id(self):
        return secrets.token_hex(16)

    def garbage_collect(self) -> dict:
        """Delete expired objects and transfers; never touch other paths."""
        now=time.time()
        expired_objects=0
        expired_transfers=0
        with self.locked():
            for p in list(self.transfers.glob("*.json")):
                try:
                    m=json.loads(p.read_text(encoding="utf-8"))
                    tid=m.get("id","")
                    if not TID_RE.fullmatch(str(tid)) or p.name!=tid+".json":
                        continue
                    if now - float(m.get("created",0)) > TRANSFER_TTL:
                        (self.tmp/(tid+".part")).unlink(missing_ok=True)
                        p.unlink()
                        expired_transfers+=1
                except (OSError, ValueError, KeyError, TypeError):
                    continue
            for p in list(self.objects.glob("*.json")):
                try:
                    m=json.loads(p.read_text(encoding="utf-8"))
                    sha=m.get("id","")
                    if not SHA_RE.fullmatch(str(sha)) or p.name!=sha+".json":
                        continue
                    if now > float(m.get("expires",0)):
                        # Do not delete an artifact while an active delivery depends on it.
                        active=False
                        for q in self.transfers.glob("*.json"):
                            try:
                                tr=json.loads(q.read_text(encoding="utf-8"))
                                if tr.get("artifact_id")==sha and tr.get("status")=="pending":
                                    active=True
                                    break
                            except (OSError, ValueError):
                                continue
                        if active:
                            continue
                        self._obj_path(sha).unlink(missing_ok=True)
                        p.unlink()
                        expired_objects+=1
                except (OSError, ValueError, TypeError, KeyError):
                    continue
        return {"ok":True,"expired_objects":expired_objects,"expired_transfers":expired_transfers}

    def begin_import(self, source_host: str, source_path: str, ttl_days: int = 7) -> dict:
        if source_host not in HOSTS:
            raise ValueError("source_host must be windows or am02")
        self.garbage_collect()
        ttl_days = int(ttl_days)
        if ttl_days < 1 or ttl_days > STORE_MAX_TTL_DAYS:
            raise ValueError("retention must be 1-30 days")
        source = self._request(source_host, "/artifact/info?" +
                               __import__("urllib.parse",fromlist=["urlencode"]).urlencode({"path":source_path}))
        sha = str(source["sha256"])
        if not SHA_RE.fullmatch(sha):
            raise ValueError("peer returned invalid SHA256")
        name = safe_filename(source["name"])
        size = int(source["size"])
        if not 0 <= size <= MAX_ARTIFACT_BYTES:
            raise ValueError("file exceeds 2 GiB limit")
        with self.locked():
            try:
                prior=self._object_info(sha)
                return {"ok":True,"already_stored":True,"artifact_id":sha,"size":size,
                        "name":prior["name"],"complete":True}
            except ValueError:
                pass
            if self._quota_bytes() + self._reserved_import_bytes() + size > MAX_STORE_BYTES:
                raise ValueError("store quota exceeded")
            if self._pending_count() >= MAX_TRANSFERS:
                raise ValueError("too many active transfers; finish or cancel old transfers")
            tid=self._new_id()
            info={"id":tid,"op":"import","source_host":source_host,
                  "source_path":str(source_path),"name":name,
                  "size":size,"sha256":sha,"mtime_ns":int(source["mtime_ns"]),
                  "created":time.time(),"updated":time.time(),"ttl_days":ttl_days,
                  "status":"pending"}
            (self.tmp/(tid+".part")).touch(exist_ok=False)
            self._save_transfer(info)
            return {"ok":True,"transfer_id":tid,"source_host":source_host,
                    "size":size,"offset":0,"artifact_id":sha,"complete":False}

    def begin_delivery(self, artifact_id: str, target_host: str,
                       filename: str | None = None) -> dict:
        if target_host not in HOSTS:
            raise ValueError("target_host must be windows or am02")
        self.garbage_collect()
        with self.locked():
            if self._pending_count() >= MAX_TRANSFERS:
                raise ValueError("too many active transfers; finish or cancel old transfers")
            item=self._object_info(str(artifact_id))
            name=safe_filename(filename or item["name"])
            tid=self._new_id()
            remote=self._request(target_host,"/artifact/begin","POST",
                                 {"upload_id":tid,"filename":name,
                                  "size":item["size"],"sha256":artifact_id})
            offset=int(remote["offset"])
            if not 0 <= offset <= item["size"]:
                raise ValueError("peer returned invalid upload offset")
            info={"id":tid,"op":"deliver","artifact_id":artifact_id,
                  "target_host":target_host,"name":name,
                  "size":item["size"],"sha256":artifact_id,"created":time.time(),
                  "updated":time.time(),"status":"pending"}
            self._save_transfer(info)
            return {"ok":True,"transfer_id":tid,"target_host":target_host,
                    "artifact_id":artifact_id,"size":item["size"],"offset":offset}

    def advance(self, transfer_id: str, max_chunks: int = 16) -> dict:
        max_chunks=int(max_chunks)
        if max_chunks < 1 or max_chunks > 128:
            raise ValueError("max_chunks must be between 1 and 128")
        with self.locked():
            task=self._transfer(transfer_id)
            if task["status"] == "complete":
                return {"ok":True,"transfer_id":transfer_id,"complete":True,
                        "offset":task["size"],"size":task["size"],"artifact_id":task.get("artifact_id")}
            if task["status"]!="pending":
                raise ValueError("transfer not pending")
            size=int(task["size"])
            if task["op"]=="import":
                partial=self.tmp/(transfer_id+".part")
                if not partial.is_file():
                    raise ValueError("partial file missing")
                offset=partial.stat().st_size
            else:
                # Start is idempotent: asking the peer returns actual persisted offset.
                data=self._request(task["target_host"],"/artifact/begin","POST",
                    {"upload_id":transfer_id,"filename":task["name"],
                     "size":size,"sha256":task["sha256"]})
                offset=int(data["offset"])
            if offset < 0 or offset > size:
                raise ValueError("transfer offset out of range")
            done=0
            for _ in range(max_chunks):
                if offset>=size:
                    break
                count=min(CHUNK_BYTES,size-offset)
                if task["op"]=="import":
                    q=__import__("urllib.parse",fromlist=["urlencode"]).urlencode({
                        "path":task["source_path"],"offset":offset,
                        "count":count,"size":size,"mtime_ns":task["mtime_ns"]})
                    remote=self._request(task["source_host"],"/artifact/chunk?"+q)
                    blob=base64.b64decode(remote["data"],validate=True)
                    if len(blob)!=count or hashlib.sha256(blob).hexdigest()!=remote["sha256_chunk"]:
                        raise ValueError("source chunk corrupted")
                    with partial.open("ab") as f:
                        f.write(blob)
                        f.flush()
                        os.fsync(f.fileno())
                    offset+=len(blob)
                else:
                    obj=self._obj_path(task["artifact_id"])
                    with obj.open("rb") as f:
                        f.seek(offset)
                        blob=f.read(count)
                    if len(blob)!=count:
                        raise ValueError("object EOF")
                    remote=self._request(task["target_host"],"/artifact/chunk","POST",{
                        "upload_id":transfer_id,"offset":offset,
                        "data":base64.b64encode(blob).decode("ascii"),
                        "sha256_chunk":hashlib.sha256(blob).hexdigest()})
                    next_offset=int(remote["offset"])
                    if next_offset!=offset+count:
                        raise ValueError("peer upload offset mismatch")
                    offset=next_offset
                done+=1
            self._save_transfer(task)
            return {"ok":True,"transfer_id":transfer_id,"offset":offset,"size":size,
                    "complete":offset==size,"progress_percent":round(100*offset/max(1,size),2),
                    "chunks":done}

    def finish(self, transfer_id: str) -> dict:
        with self.locked():
            task=self._transfer(transfer_id)
            if task["status"]=="complete":
                return {"ok":True,"transfer_id":transfer_id,"already_complete":True,
                        "artifact_id":task.get("artifact_id"),"destination":task.get("destination")}
            if task["op"]=="import":
                part=self.tmp/(transfer_id+".part")
                if not part.is_file() or part.stat().st_size!=task["size"]:
                    raise ValueError("transfer incomplete")
                actual=sha256_file(part)
                if actual!=task["sha256"]:
                    raise ValueError("final checksum mismatch")
                obj=self._obj_path(actual)
                if obj.exists():
                    if obj.stat().st_size!=task["size"] or sha256_file(obj)!=actual:
                        raise ValueError("stored object collision")
                    part.unlink()
                else:
                    os.replace(part,obj)
                meta={"id":actual,"name":task["name"],"size":task["size"],
                      "created":time.time(),"expires":time.time()+86400*task["ttl_days"],
                      "source_host":task["source_host"],"sha256":actual}
                json_atomic(self._meta_path(actual),meta)
                task["artifact_id"]=actual
                task["destination"]="store"
            else:
                resp=self._request(task["target_host"],"/artifact/finish","POST",
                                   {"upload_id":transfer_id})
                if str(resp.get("sha256"))!=task["sha256"] or int(resp["size"])!=task["size"]:
                    raise ValueError("target final SHA256 mismatch")
                task["destination"]=resp["path"]
            task["status"]="complete"
            self._save_transfer(task)
            return {"ok":True,"transfer_id":transfer_id,"complete":True,
                    "artifact_id":task["artifact_id"],
                    "size":task["size"],"destination":task["destination"]}

    def transfer_status(self, transfer_id: str) -> dict:
        with self.locked():
            task=self._transfer(transfer_id)
            if task["status"]=="complete":
                offset=task["size"]
            elif task["op"]=="import":
                p=self.tmp/(transfer_id+".part")
                offset=p.stat().st_size if p.is_file() else 0
            else:
                r=self._request(task["target_host"],"/artifact/begin","POST",
                                {"upload_id":transfer_id,"filename":task["name"],
                                 "size":task["size"],"sha256":task["sha256"]})
                offset=int(r["offset"])
            return {"ok":True,"transfer_id":transfer_id,"type":task["op"],"status":task["status"],
                    "artifact_id":task.get("artifact_id"),"size":task["size"],"offset":offset,
                    "progress_percent":round(100*offset/max(1,task["size"]),2)}

    def list_objects(self, limit: int=40) -> dict:
        self.garbage_collect()
        limit=max(1,min(int(limit),200))
        with self.locked():
            all_objects=[]
            for p in self.objects.glob("*.json"):
                try:
                    data=json.loads(p.read_text(encoding="utf-8"))
                    if time.time()<data["expires"] and self._obj_path(data["id"]).is_file():
                        all_objects.append(data)
                except (OSError,KeyError,ValueError):
                    continue
            all_objects.sort(key=lambda x:x.get("created",0),reverse=True)
            return {"ok":True,"total":len(all_objects),"returned":min(limit,len(all_objects)),
                    "objects":all_objects[:limit],"quota_bytes":MAX_STORE_BYTES,
                    "used_bytes":self._quota_bytes(),
                    "reserved_bytes":self._reserved_import_bytes()}

    def info(self, artifact_id: str) -> dict:
        with self.locked():
            return {"ok":True,"artifact":self._object_info(str(artifact_id))}

    def delete(self, artifact_id: str) -> dict:
        with self.locked():
            self._object_info(str(artifact_id))
            for x in self.transfers.glob("*.json"):
                t=json.loads(x.read_text(encoding="utf-8"))
                if t.get("artifact_id")==artifact_id and t.get("status")=="pending":
                    raise ValueError("artifact has an active delivery")
            self._obj_path(artifact_id).unlink()
            self._meta_path(artifact_id).unlink()
            return {"ok":True,"deleted":artifact_id}

    def abort(self, transfer_id: str) -> dict:
        with self.locked():
            task=self._transfer(transfer_id)
            if task["status"]=="complete":
                raise ValueError("cannot abort completed transfer")
            if task["op"]=="deliver":
                self._request(task["target_host"],"/artifact/abort","POST",{"upload_id":transfer_id})
            else:
                (self.tmp/(transfer_id+".part")).unlink(missing_ok=True)
            (self.transfers/(transfer_id+".json")).unlink(missing_ok=True)
            return {"ok":True,"aborted":transfer_id}

