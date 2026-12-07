"""Candidate personal Telegram read-only client. Not registered in MCP yet.

The Telethon library and an owner-authorized API application are required.
All credentials are entered locally; no account or messages are accessed
by importing this module or running its offline tests.
"""
from __future__ import annotations
import asyncio
import getpass
import os
import sys
from .telegram_session import validate_record,approved_peer,save_new

MAX_TEXT=4000

def make_client(record):
    from telethon import TelegramClient
    from telethon.sessions import StringSession
    return TelegramClient(StringSession(record.get("session","")),record["api_id"],record["api_hash"],
        receive_updates=False,timeout=10,request_retries=0,connection_retries=0,
        auto_reconnect=False,flood_sleep_threshold=0)

def input_peer(peer):
    from telethon.tl.types import InputPeerUser,InputPeerChat,InputPeerChannel
    if peer["kind"]=="user":return InputPeerUser(peer["id"],peer["access_hash"])
    if peer["kind"]=="channel":return InputPeerChannel(peer["id"],peer["access_hash"])
    return InputPeerChat(peer["id"])

def peer_record(entity,alias):
    from telethon.tl.types import InputPeerUser,InputPeerChat,InputPeerChannel
    if isinstance(entity,InputPeerUser):
        return {"alias":alias,"kind":"user","id":entity.user_id,"access_hash":entity.access_hash}
    if isinstance(entity,InputPeerChannel):
        return {"alias":alias,"kind":"channel","id":entity.channel_id,"access_hash":entity.access_hash}
    if isinstance(entity,InputPeerChat):
        return {"alias":alias,"kind":"chat","id":entity.chat_id,"access_hash":0}
    raise ValueError("Unsupported Telegram conversation type")

async def fetch_messages(record,alias,limit=10,query=None,*,client_factory=make_client,peer_factory=input_peer):
    validate_record(record)
    peer=approved_peer(record,alias)
    if type(limit) is not int or not 1<=limit<=20:
        raise ValueError("Limit must be 1..20")
    if query is not None and (not isinstance(query,str) or not query.strip() or len(query)>200):
        raise ValueError("Search query must be 1..200 characters")
    client=client_factory(record)
    try:
        await client.connect()
        if not await client.is_user_authorized():
            raise ValueError("Telegram enrollment is no longer authorized")
        me=await client.get_me()
        if me is None or getattr(me,"bot",False) or me.id!=record["account_id"]:
            raise ValueError("Telegram account identity changed")
        entity=peer_factory(peer)
        kwargs={"limit":limit}
        if query is not None:kwargs["search"]=query
        rows=await client.get_messages(entity,**kwargs)
        return {"ok":True,"alias":alias,"messages":[
            {"id":item.id,"date":item.date.isoformat() if item.date else None,
             "text":str(getattr(item,"raw_text","") or "")[:MAX_TEXT],
             "has_media":bool(getattr(item,"media",None))}
            for item in rows[:limit] if item is not None]}
    finally:
        await client.disconnect()

async def _enroll(config):
    from .telegram_session import storage_path
    import re
    if storage_path(config).exists():
        raise ValueError("Existing enrollment is preserved; revoke it locally before creating another")
    api_id=int(input("Telegram API ID: ").strip())
    api_hash=getpass.getpass("Telegram API hash: ").strip()
    if not 1<=api_id<2**31 or not re.fullmatch(r"[a-fA-F0-9]{32}",api_hash):
        raise ValueError("Invalid API application credentials")
    phone=getpass.getpass("Telegram phone number: ").strip()
    record={"version":1,"api_id":api_id,"api_hash":api_hash,"session":""}
    client=make_client(record)
    stored=False
    try:
        await client.start(phone=phone,code_callback=lambda:getpass.getpass("Telegram login code: "),
            password=lambda:getpass.getpass("Telegram two-step verification password: "),max_attempts=1)
        me=await client.get_me()
        if me is None or getattr(me,"bot",False):
            raise ValueError("Personal user account required")
        dialogs=await client.get_dialogs(limit=100)
        options={}
        print("Choose conversations to authorize (only this local console sees titles):")
        for i,dialog in enumerate(dialogs,1):
            try:
                peer=await client.get_input_entity(dialog.entity)
                entry=peer_record(peer,"chat-"+str(i))
            except (ValueError,TypeError):
                continue
            title="".join(c if c.isprintable() else " " for c in str(dialog.name or ""))[:100]
            print(f"{i}: {title}")
            options[i]=entry
        indices=[int(v.strip()) for v in input("Numbers, comma-separated (max 20): ").split(",") if v.strip()]
        if not 1<=len(indices)<=20 or len(set(indices))!=len(indices) or any(i not in options for i in indices):
            raise ValueError("Invalid conversation selection")
        record.update(session=client.session.save(),account_id=me.id,peers=[options[i] for i in indices])
        validate_record(record)
        if input("Type ENROLL to store the encrypted local session: ").strip()!="ENROLL":
            raise ValueError("Enrollment not approved")
        save_new(config,record)
        stored=True
        print("Telegram session encrypted for this Windows user. No credentials printed.")
    finally:
        # An abandoned new session must not remain silently authorized.
        try:
            if not stored and client.is_connected() and await client.is_user_authorized():
                await client.log_out()
        finally:
            await client.disconnect()

def enroll_local(config):
    # No MCP tool or web wizard endpoint can invoke this interactive path.
    if os.name!="nt":raise ValueError("Windows enrollment only")
    from .settings import read
    read(config)
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("Telegram enrollment requires an interactive local terminal")
    asyncio.run(_enroll(config))
