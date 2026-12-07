"""Prepare a private, read-only External MCP cloud acceptance profile.

Creates a fresh Core-only local configuration and publishes Microsoft Learn.
No existing configuration is changed. No cloud tunnel, runtime key, provider
account, or ChatGPT plugin is created. The official client may be installed
only into this pilot's own tools folder after the explicit CLI flag.
"""
import argparse
import asyncio
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from installers.safe_files import private_staging
from portable.external_manager import open_manager
from portable.external_jobs import tools as durable_tools
from portable.external_preflight import inspect
from portable.settings import write, DEFAULTS
from portable.tunnel_client_install import (
    tunnel_client_status, install_tunnel_client, CONFIRM_INSTALL,
)


async def prepare(root,binary,install_client):
    if root.exists():
        raise ValueError("Choose a new pilot directory; existing configurations are never reused")
    if not root.parent.is_dir():
        raise ValueError("Pilot parent must already exist")
    stage=private_staging(root.parent,".external-cloud-pilot-")
    # Keep path-bound enrollment identities stable: create settings only
    # after moving the empty, newly created private directory into place.
    try:
        if root.exists():
            raise ValueError("Pilot path already exists")
        stage.rename(root)
    finally:
        if stage.exists():
            stage.rmdir()
    config=root/"settings.json"
    write(config,DEFAULTS,create_only=True)
    manager=open_manager(config,create=True)
    connection=manager.registry.add(alias="mslearn",
        endpoint="https://learn.microsoft.com/api/mcp",auth="none")
    count=await manager.refresh(connection.id)
    if count<1 or "ext_mslearn__microsoft_docs_search" not in manager.snapshot(connection):
        raise RuntimeError("Public provider catalog not accepted")
    launch={"kind":"bundled","command":str(binary),
            "args_prefix":[],"cwd":str(binary.parent)}
    external=await inspect(DEFAULTS,config,launch)
    expected_count=count+len(durable_tools(manager,manager.list_published()))
    if external!={"state":"PASS","count":expected_count}:
        raise RuntimeError("Frozen local external catalog not accepted")
    detected=tunnel_client_status(config)
    if install_client and not detected["installed"]:
        detected=install_tunnel_client(config,CONFIRM_INSTALL)
    print(json.dumps({
        "config":str(config),"published_tools":count,"local_catalog":external,
        "official_client_verified":detected.get("source")=="official_github_verified",
        "client_version":detected.get("version"),
        "cloud_tunnel_created":False,"runtime_key_enrolled":False,
        "chatgpt_model_e2e":"NOT_RUN",
    },ensure_ascii=False),flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",required=True,type=Path)
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--install-official-client",action="store_true")
    args=parser.parse_args()
    root=args.root.absolute()
    binary=args.binary.resolve(strict=True)
    asyncio.run(prepare(root,binary,args.install_official_client))


if __name__=="__main__":
    main()
