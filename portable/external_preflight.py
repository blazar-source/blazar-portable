"""Read-only local tool visibility check using the exact MCP launch contract.

No upstream tool is invoked, no tunnel is started, no secret is returned.
This is local protocol evidence, not proof of cloud ChatGPT invocation.
"""
from pathlib import Path

from .external_manager import open_manager, root_path
from .external_mcp import local_session
from .catalog import enabled_tools
from . import external_jobs


async def inspect(settings,config,launch):
    config=Path(config).absolute()
    if not config.is_file() or not root_path(config).is_dir():
        return {"state":"NOT_CONFIGURED","count":0}
    try:
        manager=open_manager(config)
        if manager is None:
            raise ValueError("External manager unavailable")
        published=manager.list_published()
        expected=set(published)
        expected.update(t.name for t in external_jobs.tools(manager,published))
        if manager.skill_list():
            expected.update({"ext_skill_list","ext_skill_read"})
        if not expected:
            return {"state":"NO_PUBLISHED_TOOLS","count":0}
        executable=Path(launch["command"])
        prefix=launch["args_prefix"]
        if not isinstance(prefix,list):
            raise ValueError("Invalid launch contract")
        # No explicit role override: verify the same automatic role selection
        # used by the local MCP process launched through a private tunnel.
        async with local_session("preflight",executable,
                [*prefix,"--config",str(config),"mcp"],
                cwd=Path(launch["cwd"]),timeout=15) as session:
            await session.refresh()
            actual={t.name for t in session.catalog.values()}
        base=set(enabled_tools(settings))
        if actual!=base|expected or base&expected:
            return {"state":"CATALOG_MISMATCH","count":0}
        return {"state":"PASS","count":len(expected)}
    except Exception:
        return {"state":"LOCAL_PROBE_FAILED","count":0}
