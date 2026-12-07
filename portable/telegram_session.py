"""Windows owner-local Telegram session storage. No network at import or preflight.

A Telethon StringSession is equivalent to a credential. Do not expose its
contents through the wizard, MCP, logs, Git, or another computer.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
from installers.safe_files import absolute_path,no_links,private_new_file,read_regular

MAX_RECORD=32768

def storage_path(config:Path)->Path:
    config=absolute_path(config.absolute())
    return config.with_name(config.name+".telegram.dpapi")

def entropy(config):
    # The encrypted record is associated with the selected local config path.
    return ("BLAZAR-Portable/Telegram/v1/"+os.path.normcase(str(config.absolute()))).encode("utf-8")

def validate_record(record):
    if not isinstance(record,dict) or set(record)!={"version","api_id","api_hash","session","account_id","peers"} or type(record["version"]) is not int or record["version"]!=1:
        raise ValueError("Invalid Telegram session record")
    if type(record["api_id"]) is not int or not 1<=record["api_id"]<2**31:
        raise ValueError("Invalid Telegram API id")
    if not isinstance(record["api_hash"],str) or not re.fullmatch(r"[a-fA-F0-9]{32}",record["api_hash"]):
        raise ValueError("Invalid Telegram API hash")
    if not isinstance(record["session"],str) or not 1<=len(record["session"])<=4096 or not re.fullmatch(r"[A-Za-z0-9_+=/-]+",record["session"]):
        raise ValueError("Invalid Telegram session")
    if type(record["account_id"]) is not int or record["account_id"]<=0:
        raise ValueError("Invalid Telegram account id")
    peers=record["peers"]
    if not isinstance(peers,list) or not 1<=len(peers)<=20:
        raise ValueError("Select one to twenty approved conversations")
    ids=set()
    for peer in peers:
        if not isinstance(peer,dict) or set(peer)!={"alias","kind","id","access_hash"}:
            raise ValueError("Invalid Telegram peer")
        alias=peer["alias"]
        if not isinstance(alias,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}",alias) or alias in ids:
            raise ValueError("Invalid or duplicate Telegram peer alias")
        ids.add(alias)
        if peer["kind"] not in ("user","chat","channel") or type(peer["id"]) is not int or not 0<peer["id"]<2**63:
            raise ValueError("Invalid Telegram peer identity")
        if type(peer["access_hash"]) is not int or not -2**63<=peer["access_hash"]<2**63:
            raise ValueError("Invalid peer access hash")
        if peer["kind"]=="chat" and peer["access_hash"]!=0:
            raise ValueError("Unexpected basic-group access hash")

def save_new(config,record):
    if os.name!="nt":raise ValueError("Telegram session storage currently supports Windows")
    import win32crypt
    validate_record(record)
    raw=json.dumps(record,ensure_ascii=True,separators=(",",":")).encode()
    if len(raw)>MAX_RECORD:raise ValueError("Session record too large")
    destination=storage_path(config)
    no_links(destination)
    if not destination.parent.is_dir():
        raise ValueError("Create the local Portable configuration first")
    # No UI or machine-wide encryption; bind to the current Windows user.
    protected=win32crypt.CryptProtectData(raw,"BLAZAR Portable Telegram",entropy(config),None,None,1)
    private_new_file(destination,protected)
    return destination

def load(config):
    if os.name!="nt":raise ValueError("Telegram session storage currently supports Windows")
    import win32crypt
    path=storage_path(config)
    no_links(path)
    protected=read_regular(path,limit=MAX_RECORD*2,private=True)
    _,raw=win32crypt.CryptUnprotectData(protected,entropy(config),None,None,1)
    if len(raw)>MAX_RECORD:raise ValueError("Session record too large")
    record=json.loads(raw.decode("utf-8"))
    validate_record(record)
    return record

def status(config):
    # Only non-secret enrollment metadata is returned.
    try:
        record=load(config)
        return {"ok":True,"enrolled":True,"chat_count":len(record["peers"]),
                "live_verified":False}
    except Exception:
        return {"ok":False,"enrolled":False,"live_verified":False,
                "reason":"No readable local DPAPI enrollment"}

def approved_peer(record,alias):
    peer=next((x for x in record["peers"] if x["alias"]==alias),None)
    if peer is None:raise ValueError("Conversation not enrolled")
    return dict(peer)
