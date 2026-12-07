"""Public Windows freeze policy: use the OS UCRT and exclude unused MFC UI.

No global install, changes to the runtime source, or network access.
CPython's original VC runtime is retained only byte-for-byte; other
Windows system DLLs cannot be silently redistributed by this recipe.
"""
from pathlib import Path, PureWindowsPath
import hashlib
import os
import subprocess
import sys


def system_runtime(name):
    leaf = PureWindowsPath(name).name.lower()
    return leaf == "ucrtbase.dll" or (
        leaf.startswith(("api-ms-win-", "ext-ms-win-")) and leaf.endswith(".dll")
    )


def filter_binaries(entries, python_root=None, windows_root=None):
    """Run after Analysis, before either onefile or onedir assembly."""
    python_root = Path(python_root or sys.base_prefix).resolve()
    windows_root = Path(windows_root or os.environ["SystemRoot"]).resolve()
    result = []
    for name, source, kind in entries:
        leaf = PureWindowsPath(name).name.lower()
        src = Path(source).resolve()
        if system_runtime(name):
            continue
        if leaf.startswith("mfc") and leaf.endswith(".dll") or leaf in {"win32ui.pyd", "win32uiole.pyd"}:
            raise RuntimeError("Unused MFC GUI dependency must not be in public runtime")
        if leaf in {"vcruntime140.dll", "vcruntime140_1.dll"}:
            original = python_root / leaf
            if not original.is_file() or hashlib.sha256(original.read_bytes()).digest() != hashlib.sha256(src.read_bytes()).digest():
                raise RuntimeError("VC runtime differs from original CPython distribution")
            result.append((name, str(original), kind))
        elif src.is_relative_to(windows_root):
            raise RuntimeError("Unexpected system-origin native binary: " + leaf)
        else:
            result.append((name, source, kind))
    return result


def freeze(args, *, cwd, timeout=1200, runner=None):
    """Generate an auditable spec, then filter the Analysis TOC.

    Keep original spec for private tests, explicitly use this function for
    the public Windows package. Excluding win32ui is necessary before
    binary dependency analysis so that MFC does not become a dependency.
    """
    run = runner or subprocess.run
    spec = Path(args[args.index("--specpath")+1])
    dist = args[args.index("--distpath")+1]
    work = args[args.index("--workpath")+1]
    name = args[args.index("--name")+1]
    clean = []
    skip = False
    for v in args[3:]:
        if skip:
            skip = False
            continue
        if v in ("--distpath", "--workpath"):
            skip = True
            continue
        if v in ("--clean", "--noconfirm"):
            continue
        clean.append(v)
    clean[-1:-1] = ["--exclude-module", "win32ui", "--exclude-module", "win32uiole"]
    run([args[0], "-m", "PyInstaller.utils.cliutils.makespec", *clean],
        cwd=cwd, check=True, timeout=120)
    target = spec / (name + ".spec")
    s = target.read_text(encoding="utf-8")
    marker = "pyz = PYZ(a.pure)"
    if s.count(marker) != 1:
        raise RuntimeError("Unexpected PyInstaller spec structure")
    # Use the exact reviewed build helper rather than a mutable global hook.
    s = s.replace(marker,
        "import sys\n"
        + "sys.path.insert(0, " + repr(str(Path(cwd).resolve())) + ")\n"
        + "from tools.public_windows_payload import filter_binaries\n"
        + "a.binaries = filter_binaries(a.binaries)\n"
        + marker)
    target.write_text(s, encoding="utf-8")
    run([args[0], "-m", "PyInstaller", "--clean", "--noconfirm",
         "--distpath", dist, "--workpath", work, str(target)],
        cwd=cwd, check=True, timeout=timeout)
