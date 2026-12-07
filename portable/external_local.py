"""Owner-enrolled STDIO server launch descriptors.

A local MCP server runs with its owner's OS permissions, not inside a sandbox.
Only the explicitly enrolled executable/arguments and working directory are used.
Selected executable and code-file hashes must match at each launch.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat

from installers.safe_files import absolute_path, no_links


def file_hash(path: str) -> str:
    p=absolute_path(Path(path))
    if not p.is_file():
        raise ValueError("Expected a regular program or code file")
    fd=os.open(p,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)|getattr(os,"O_BINARY",0))
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Expected a regular program or code file")
        return hashlib.file_digest(stream,"sha256").hexdigest()


def validate_launch(program,argv,cwd,files,env_names):
    if not isinstance(program,str) or not isinstance(cwd,str):
        raise ValueError("Program and working directory required")
    if not Path(program).is_absolute() or ".." in Path(program).parts or not Path(cwd).is_absolute():
        raise ValueError("Absolute local paths required")
    if os.name=="nt" and Path(program).suffix.lower()!=".exe":
        raise ValueError("Select a native executable; no implicit shell")
    if not isinstance(argv,tuple) or len(argv)>64 or any(
        not isinstance(x,str) or len(x)>4096 or "\0" in x for x in argv):
        raise ValueError("Invalid argument list")
    if not isinstance(files,tuple) or not files or len(files)>64:
        raise ValueError("Invalid reviewed file list")
    if any(not isinstance(item,tuple) or len(item)!=2 or not isinstance(item[0],str)
           or not Path(item[0]).is_absolute() or not isinstance(item[1],str)
           or not re.fullmatch("[a-f0-9]{64}",item[1]) for item in files):
        raise ValueError("Invalid reviewed file identity")
    paths=[os.path.normcase(item[0]) for item in files]
    if len(set(paths))!=len(paths):
        raise ValueError("Duplicate program identity")
    if not isinstance(env_names,tuple) or len(env_names)>32 or any(not isinstance(x,str) for x in env_names) or len({x.upper() for x in env_names})!=len(env_names):
        raise ValueError("Invalid environment variable names")
    if any(not isinstance(x,str) or not re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,127}",x) for x in env_names):
        raise ValueError("Invalid environment variable name")


def descriptor(program,argv,cwd,review_files,env_names):
    if not isinstance(argv,list) or not isinstance(review_files,list) or not isinstance(env_names,list):
        raise ValueError("Arguments, reviewed files and environment names must be arrays")
    if not isinstance(program,str) or not isinstance(cwd,str):
        raise ValueError("Program and working directory required")
    p=Path(program)
    d=Path(cwd)
    if not p.is_absolute() or not d.is_absolute():
        raise ValueError("Select absolute paths")
    target=absolute_path(p.resolve(strict=True))
    d=absolute_path(d.resolve(strict=True))
    if not d.is_dir() or not p.is_file():
        raise ValueError("Program or directory missing")
    if os.name!="nt" and not os.access(p,os.X_OK):
        raise ValueError("Program is not executable")
    paths=[target]
    # Preserve exact arguments; review explicit files plus existing ordinary
    # script/file arguments. Arbitrary transitive dependencies aren't sandboxed.
    for raw in review_files:
        if not isinstance(raw,str) or not Path(raw).is_absolute():
            raise ValueError("Review files must be absolute")
        paths.append(absolute_path(Path(raw)))
    for raw in argv:
        if not isinstance(raw,str):
            raise ValueError("Arguments must be strings")
        if raw.startswith("-") or not raw or len(raw)>4096:
            continue
        try:
            candidate=Path(raw)
            if not candidate.is_absolute(): candidate=d/candidate
            if candidate.is_file():
                paths.append(absolute_path(candidate))
        except OSError:
            raise ValueError("Cannot review local argument file") from None
    paths=list(dict.fromkeys(paths))
    if len(paths)>64:
        raise ValueError("Too many reviewed files")
    fields={"program":str(p),"argv":tuple(argv),"cwd":str(d),
            "files":tuple((str(f),file_hash(str(f))) for f in paths),
            "env_names":tuple(env_names)}
    validate_launch(**fields)
    return fields


def verify_launch(connection):
    validate_launch(connection.program,connection.argv,connection.cwd,connection.files,connection.env_names)
    directory=absolute_path(Path(connection.cwd))
    if not directory.is_dir():
        raise ValueError("EXTERNAL_STDIO_DIRECTORY_MISSING")
    # Keep the original invocation path (Python venv symlinks are meaningful)
    # while pinning and checking the resolved executable target.
    if Path(connection.program).resolve(strict=True)!=Path(connection.files[0][0]):
        raise ValueError("EXTERNAL_STDIO_PROGRAM_TARGET_CHANGED_REENROLL_REQUIRED")
    for path,sha in connection.files:
        if file_hash(path)!=sha:
            raise ValueError("EXTERNAL_STDIO_PROGRAM_CHANGED_REVIEW_REQUIRED")
    return Path(connection.program),list(connection.argv),directory


def set_env(registry,identity,vault,name,value):
    from .external_connections import VaultError
    with registry.lease(identity):
        c=registry.get(identity)
        if c.transport!="stdio" or name not in c.env_names:
            raise ValueError("Environment variable not enrolled")
        if not isinstance(value,str) or not value or len(value)>32768 or "\0" in value:
            raise ValueError("Invalid environment value")
        binding=registry.binding(c)
        record=vault.load(binding) or {"kind":"stdio-env","values":{}}
        if record.get("kind")!="stdio-env" or not isinstance(record.get("values"),dict):
            raise VaultError("STDIO environment record invalid")
        record["values"][name]=value
        vault.save(binding,record)


def environment(registry,c,vault):
    from .external_connections import VaultError
    if not c.env_names:return {}
    record=vault.load(registry.binding(c))
    if not record or record.get("kind")!="stdio-env" or not isinstance(record.get("values"),dict):
        raise VaultError("STDIO environment enrollment required")
    values=record["values"]
    if not set(c.env_names)<=set(values) or any(
        not isinstance(values[n],str) or not values[n] or "\0" in values[n] for n in c.env_names):
        raise VaultError("STDIO environment enrollment incomplete")
    return {n:values[n] for n in c.env_names}
