"""Use the existing system Secret Service via its trusted system Python GI.

This is an optional Linux backend when libsecret's CLI is not installed.
No packages are installed and no existing records are enumerated.
Only one BLAZAR-specific binding is accessed per operation.
"""
from pathlib import Path
import os
import re
import subprocess

SYSTEM_PYTHON=Path("/usr/bin/python3")
SCRIPT="""
import sys
import gi
gi.require_version('Secret','1')
from gi.repository import Secret
action,binding=sys.argv[1:]
if action=='probe':
    sys.exit(0)
schema=Secret.Schema.new('org.blazar.external-mcp.v1',Secret.SchemaFlags.DONT_MATCH_NAME,
                         {'blazar':Secret.SchemaAttributeType.STRING,'binding':Secret.SchemaAttributeType.STRING})
attrs={'blazar':'external-mcp-v1','binding':binding}
if action=='lookup':
    value=Secret.password_lookup_sync(schema,attrs,None)
    if value is None: sys.exit(3)
    sys.stdout.write(value)
elif action=='store':
    if not Secret.password_store_sync(schema,attrs,Secret.COLLECTION_DEFAULT,
                                       'BLAZAR External MCP',sys.stdin.read(),None):
        sys.exit(2)
elif action=='clear':
    if not Secret.password_clear_sync(schema,attrs,None):
        sys.exit(3)
else:
    sys.exit(2)
"""


def _system_python():
    if os.name=="nt" or not os.getenv("DBUS_SESSION_BUS_ADDRESS"):
        raise RuntimeError("Linux Secret Service requires a user DBus session")
    target=SYSTEM_PYTHON.resolve(strict=True)
    for p in (target,*target.parents):
        st=p.stat()
        if st.st_uid!=0 or st.st_mode & 0o022:
            raise RuntimeError("Untrusted system Python")
    if not str(target).startswith("/usr/bin/") or not target.is_file():
        raise RuntimeError("Trusted system Python unavailable")
    return str(target)


def run(action,binding="",secret=None):
    if action not in {"probe","lookup","store","clear"} or (action!="probe" and not re.fullmatch("[a-f0-9]{64}",binding)):
        raise ValueError("Invalid Secret Service operation")
    env=dict(os.environ)
    for k in ("PYTHONPATH","PYTHONHOME","GI_TYPELIB_PATH","LD_PRELOAD","LD_LIBRARY_PATH"):
        env.pop(k,None)
    return subprocess.run([_system_python(),"-I","-c",SCRIPT,action,binding],
                          input=secret,text=True,capture_output=True,timeout=20,
                          env=env,check=False)


def available():
    try:
        return run("probe").returncode==0
    except Exception:
        return False
