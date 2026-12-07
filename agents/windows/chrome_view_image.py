"""Bounded Chrome tab preview validation, shared by the Windows native host
and Personal adapter. Never accepts caller-supplied paths or raw scripts."""
from __future__ import annotations

import base64
import hashlib
import io
import re
from PIL import Image, UnidentifiedImageError

MAX_BYTES=175000
MAX_EDGE=1600
MIMES={"image/png":"png","image/jpeg":"jpeg"}
ORIGIN=re.compile(r"https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z0-9-]+")
DESCRIPTION="Show one explicitly requested eligible active HTTPS tab from ordinary Chrome as an image. Requires the owner-enabled tab screenshot permission; authentication and unverified visible frames are refused. Never switches tabs automatically."

def validate_args(tab_id,expected_origin,max_width=1280):
    if type(tab_id) is not int or tab_id<0:raise ValueError("Invalid tab ID")
    if type(max_width) is not int or not 640<=max_width<=MAX_EDGE:raise ValueError("Invalid max_width")
    if not isinstance(expected_origin,str) or len(expected_origin)>253 or not ORIGIN.fullmatch(expected_origin):raise ValueError("Expected exact HTTPS origin")
    host=expected_origin[8:]
    if all(c.isdigit() or c=="." for c in host) or host.endswith((".localhost",".local",".internal",".lan",".home",".test",".invalid")) or host in {"accounts.google.com","login.microsoftonline.com","login.live.com","appleid.apple.com","id.apple.com"}:raise ValueError("Origin refused")

def decode_image(data,mime,max_width):
    if mime not in MIMES or not isinstance(data,str) or len(data)>4*((MAX_BYTES+2)//3):raise ValueError("Invalid Chrome image payload")
    raw=base64.b64decode(data,validate=True)
    if not 64<=len(raw)<=MAX_BYTES:raise ValueError("Invalid Chrome image size")
    try:
        with Image.open(io.BytesIO(raw)) as im:
            if im.format!=MIMES[mime].upper() or not 1<=im.width<=max_width or not 1<=im.height<=MAX_EDGE:
                raise ValueError("Invalid Chrome image format or geometry")
            size=im.size
            im.verify()
        with Image.open(io.BytesIO(raw)) as im:im.load()
    except (UnidentifiedImageError,OSError,Image.DecompressionBombError) as exc:raise ValueError("Invalid Chrome image") from exc
    return raw,size

def validate_capture(result,tab_id,max_width):
    if not isinstance(result,dict) or result.get("ok") is not True or result.get("source")!="chrome_tab" or type(result.get("tab_id")) is not int or result["tab_id"]!=tab_id:raise ValueError("Capture receipt mismatch")
    mime=result.get("mime_type")
    raw,size=decode_image(result.get("data"),mime,max_width)
    if result.get("format")!=MIMES[mime] or result.get("bytes")!=len(raw) or result.get("sha256")!=hashlib.sha256(raw).hexdigest() or (result.get("width"),result.get("height"))!=size:raise ValueError("Capture integrity mismatch")
    return raw,MIMES[mime]

def from_mcp(content,max_width):
    if not isinstance(content,list) or len(content)!=1 or not isinstance(content[0],dict) or content[0].get("type")!="image":raise ValueError("Expected one native MCP image")
    item=content[0];mime=item.get("mimeType")
    raw,size=decode_image(item.get("data"),mime,max_width)
    return {"ok":True,"source":"chrome_tab","mime_type":mime,"format":MIMES[mime],"width":size[0],"height":size[1],"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"data":base64.b64encode(raw).decode("ascii")}
