"""Package a tested Windows/Linux x64 Portable bundle for a private recipient.

Only the frozen application and selected user-facing documents are included.
No working repository, user settings, browser profile or device pairing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
GUIDES = (
    "START-HERE.html",
    "START-HERE.en.html",
    "CHANGELOG.md",
    "docs/assets/blazar-banner.svg",
    "docs/QUICK_START.md",
    "docs/INSTALL_WITH_AI.md",
    "docs/INSTALL_WITH_AI.en.md",
    "docs/QUICK_START.en.md",
    "docs/CHROME_EXTENSION.md",
    "docs/CHROME_FILES.md",
    "docs/CHROME_TAB_CAPTURE_034.md",
    "docs/CHROME_EXPORT_035.md",
    "docs/CHROME_VIEW_IDENTITY_036.md",
    "docs/CHATGPT_CONNECT.md",
    "docs/CHATGPT_CONNECT.en.md",
    "docs/CHATGPT_TUNNEL_WIZARD_01.md",
    "docs/CHATGPT_TUNNEL_INSTALL_03.md",
    "docs/CHATGPT_PROFILE_DOCTOR_04.md",
    "docs/CHATGPT_TUNNEL_RUNTIME_KEY_05.md",
    "docs/CHATGPT_TUNNEL_LIFECYCLE_06.md",
    "docs/CHATGPT_TUNNEL_RECOVERY_07.md",
    "docs/LICENSING.md",
    "docs/PORTABLE_BUNDLE.md",
    "docs/EXTERNAL_MCP_MANAGER.md",
    "docs/EXTERNAL_MCP_MANAGER.en.md",
    "docs/assets/blazarart-donate.png",
    "VERSION",
)
QR_SHA = "87ef5a472fe0b9a368ff0942723893d8f9c6d72872add2aeb4f0bc4c1767d6e8"
FORBIDDEN_NAMES = {
    ".git", ".env", "settings.json", "agent_config.json", "clients.json",
    "owner.json", "native-host.json", "secrets", "credentials", "cookies",
    "browser-workspaces", "browser-upload-grants", "captures", "connections.json",
}


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_bundle_root(bundle: Path, platform: str, *, public_windows=False):
    """Reject missing, foreign, or altered root payloads before packaging."""
    executable = "BLAZAR-Portable.exe" if platform == "Windows" else "BLAZAR-Portable"
    expected = {executable, "_internal", "LICENSE", "NOTICE"}
    if platform == "Windows":
        expected |= {"BLAZAR-Portable-Recovery.exe", "portable-recovery-package.json"}
    if public_windows:
        if platform != "Windows":
            raise ValueError("Public Windows package is Windows only")
        expected |= {"BINARY_TERMS.txt", "THIRD_PARTY_NOTICES.txt",
                     "THIRD_PARTY_COMPONENTS.json", "THIRD_PARTY_SOURCE"}
    if bundle.is_symlink() or {p.name for p in bundle.iterdir()} != expected:
        raise ValueError("Unexpected frozen bundle root inventory")
    for name in expected:
        p = bundle / name
        if p.is_symlink() or (hasattr(p, "is_junction") and p.is_junction()):
            raise ValueError("Linked bundle root member: " + name)
        if name in {"_internal", "THIRD_PARTY_SOURCE"}:
            if not p.is_dir():
                raise ValueError("Missing internal runtime")
        elif not p.is_file():
            raise ValueError("Missing regular bundle file: " + name)
    if platform == "Windows":
        if __package__:
            from .build_recovery_windowed import gui_pe
        else:
            from build_recovery_windowed import gui_pe
        helper = bundle / "BLAZAR-Portable-Recovery.exe"
        receipt = json.loads((bundle / "portable-recovery-package.json").read_text(encoding="utf-8"))
        if receipt != {"entrypoint": "portable.recovery_entry", "sha256": sha(helper)}:
            raise ValueError("Recovery package receipt mismatch")
        if not gui_pe(helper.read_bytes()):
            raise ValueError("Recovery executable must use the Windows GUI subsystem")
    return executable


def readme(name, platform="Windows", public_windows=False):
    s = (ROOT / name).read_text(encoding="utf-8")
    en = name == "README.en.md"
    start = "### Other installation options" if en else "### Другие варианты установки"
    # Keep support and license sections; replace only the final advanced-install
    # section and remove download links from the copy already inside the ZIP.
    s = "\n".join(line for line in s.splitlines()
                  if not ("/releases/download/" in line
                          or line.startswith(("[Release notes", "[Описание версии")))) + "\n"
    if s.count(start) != 1:
        raise ValueError(f"Expected one installation-options heading in {name}")
    s = s[:s.index(start)] + ("### Included in this ZIP\n\nOpen [START-HERE.en.html](START-HERE.en.html) for the English visual guide or [START-HERE.html](START-HERE.html) for Russian. The detailed guides and original donation QR are included. Keep the executable, _internal folder, LICENSE and NOTICE together. This ZIP is an unsigned private Windows test. See BUILD-INFO.json and SHA256SUMS.txt for package provenance.\n" if en else "### Что находится в этом ZIP\n\nОткрой [START-HERE.html](START-HERE.html) — это короткая наглядная инструкция. [English](START-HERE.en.html). Подробные инструкции и оригинальный донатный QR уже внутри. Храни EXE, папку _internal, LICENSE и NOTICE вместе. Это неподписанная закрытая Windows-сборка. Состав и контрольные суммы записаны в BUILD-INFO.json и SHA256SUMS.txt.\n")
    if platform == "Linux":
        s += ("\n### Linux launch\n\nExtract the entire ZIP, then run `./BLAZAR-Portable` from its folder. If your extraction tool removed the executable bit, restore it with `chmod +x BLAZAR-Portable`. The wizard opens in a browser. See [the platform guide](docs/PORTABLE_BUNDLE.md) for requirements; Windows instructions elsewhere in this README apply to the separate Windows package.\n" if en else "\n### Запуск в Linux\n\nРаспакуй весь ZIP и запусти `./BLAZAR-Portable` из его папки. Если распаковщик сбросил право запуска, восстанови его командой `chmod +x BLAZAR-Portable`. Мастер откроется в браузере. Требования указаны в [инструкции по платформам](docs/PORTABLE_BUNDLE.md); шаги для Windows в этом README относятся к отдельной Windows-сборке.\n")
        s = s.replace("unsigned private Windows test", "unsigned private Linux test").replace("неподписанная закрытая Windows-сборка", "неподписанная закрытая Linux-сборка")
    if public_windows:
        s = s.replace("unsigned private Windows test", "unsigned public Windows alpha")
        s = s.replace("неподписанная закрытая Windows-сборка", "неподписанная публичная Windows alpha")
        s += ("\nRead BINARY_TERMS.txt and THIRD_PARTY_NOTICES.txt before running. "
              "Keep the complete extracted directory together.\n" if en else
              "\nПеред запуском прочитай BINARY_TERMS.txt и THIRD_PARTY_NOTICES.txt. "
              "Сохраняй весь распакованный каталог вместе.\n")
    return s.encode("utf-8")


def document_links(relative, text, included, revision):
    """Keep shipped links local; point historical developer docs to exact Git."""
    def replace(match):
        link = match.group(1)
        if "://" in link or link.startswith(("#", "mailto:")):
            return match.group(0)
        path, separator, fragment = link.partition("#")
        target = posixpath.normpath(posixpath.join(str(PurePosixPath(relative).parent), path))
        if target in included:
            return match.group(0)
        if (target.startswith("../") or PurePosixPath(target).is_absolute()
                or not (ROOT / target).is_file()):
            raise ValueError(f"Missing document link: {relative}: {link}")
        url = f"https://github.com/blazar-source/blazar-portable/blob/{revision}/{target}"
        return "](" + url + (separator + fragment if separator else "") + ")"
    return re.sub(r"\]\(([^)]+)\)", replace, text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-windows", action="store_true")
    parser.add_argument("--platform", choices=("Windows", "Linux"), default="Windows")
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-revision", required=True)
    args = parser.parse_args()
    bundle = args.bundle.resolve()
    out = args.output.resolve()
    if not re.fullmatch(r"[a-f0-9]{40}", args.source_revision):
        raise SystemExit("Expected exact source commit SHA")
    if out.exists() or not out.parent.is_dir():
        raise SystemExit("Use a new archive filename in an existing folder")
    executable = validate_bundle_root(bundle, args.platform, public_windows=args.public_windows)
    exe = bundle / executable
    internal = bundle / "_internal"
    for notice in ("LICENSE", "NOTICE"):
        assert sha(bundle / notice) == sha(ROOT / notice), notice
    manifest = json.loads((internal / "portable/chrome_extension/manifest.json").read_text(encoding="utf-8"))
    assert manifest["version"] == "0.3.8"
    assert sha(ROOT / "docs/assets/blazarart-donate.png") == QR_SHA

    # Compare shipped user interface/Chrome resources with the reviewed source.
    for rel in ("portable/ui/index.html", "portable/ui/app.js", "portable/ui/onboarding.js", "portable/ui/i18n.js", "portable/ui/style.css",
                "portable/ui/external.html", "portable/ui/external.js",
                "portable/modules.json", "portable/chrome_extension/manifest.json",
                "portable/chrome_extension/worker.js"):
        assert sha(internal / rel) == sha(ROOT / rel), rel

    entries = {}
    for p in sorted(bundle.rglob("*")):
        if hasattr(p, "is_junction") and p.is_junction():
            raise ValueError(f"Unexpected junction in bundle: {p.relative_to(bundle)}")
        if p.is_symlink():
            # Linux frozen dependencies may use internal file symlinks. Ship
            # their verified in-bundle bytes as regular ZIP entries, never links.
            target = p.resolve(strict=True)
            if args.platform != "Linux" or not target.is_relative_to(bundle) or not target.is_file():
                raise ValueError(f"Unexpected link in bundle: {p.relative_to(bundle)}")
        if not p.is_file():
            continue
        rel = p.relative_to(bundle).as_posix()
        if any(part.lower() in FORBIDDEN_NAMES or part.lower().endswith((".key", ".pem", ".pfx", ".p12", ".dpapi", ".external")) for part in PurePosixPath(rel).parts):
            # Public TLS CA bundle is a normal certifi dependency, not a private key.
            if rel != "_internal/certifi/cacert.pem":
                raise ValueError(f"Unexpected private/config-like path: {rel}")
        entries[rel] = p

    guides = GUIDES + (("docs/RELEASE_R3.md", "docs/RELEASE_R4.md", "docs/COMPUTER_USE_R4.md", "docs/SHARED_TERMINAL_R5.md", "docs/RELEASE_R5.md", "docs/PORTABLE_INSTALLER.md", "docs/BUILD_FROM_SOURCE.md", "docs/THIRD_PARTY_NOTICES.md") if args.public_windows else ())
    for rel in guides:
        p = ROOT / rel
        assert p.is_file() and not p.is_symlink()
        entries[rel] = p
    entries["README.md"] = readme("README.md", args.platform, args.public_windows)
    entries["README.en.md"] = readme("README.en.md", args.platform, args.public_windows)
    if args.platform == "Windows":
        launch = ("Распакуй весь архив. Открой START-HERE.html и дважды нажми BLAZAR-Portable.exe.\n"
                  "English: extract the entire ZIP, open START-HERE.en.html, then double-click BLAZAR-Portable.exe.\n")
    else:
        launch = ("Распакуй весь архив. Запусти ./BLAZAR-Portable из его папки. Если нужно: chmod +x BLAZAR-Portable.\n"
                  "English: extract the entire ZIP, run ./BLAZAR-Portable from its folder; restore executable permission if needed.\n"
                  "Linux requirements / Требования Linux: docs/PORTABLE_BUNDLE.md\n")
    edition = "public unsigned alpha" if args.public_windows else "private test"
    entries["START.txt"] = (f"BLAZAR Portable — {args.platform} x64, {edition}\n\n" + launch
        + ("\nRead BINARY_TERMS.txt / Прочитай BINARY_TERMS.txt before launch.\n" if args.public_windows else "")
        + "\nGitHub, Git и отдельный Python не нужны. Для облачных чатов требуется отдельное подключение.\n"
        + "No GitHub, Git or separate Python required for local use. Cloud chats require separate connectivity.\n"
        + "Храни приложение, _internal, LICENSE и NOTICE вместе. Keep the application, _internal, LICENSE and NOTICE together.\n"
        + "Не отключай защиту ОС ради запуска сборки. Do not disable OS security to run this unsigned test build.\n").encode("utf-8-sig")
    # Include the upstream Python license from this build interpreter, if present.
    python_license = Path(sys.base_prefix) / "LICENSE.txt"
    if python_license.is_file():
        entries["LICENSES/Python-LICENSE.txt"] = python_license
    entries["LICENSES/NOTICE.txt"] = (
        "BLAZAR-authored software: PolyForm Noncommercial License 1.0.0; see LICENSE and NOTICE.\n"
        "Third-party runtime components retain their own licenses. Shipped metadata and license files "
        "under _internal are preserved. Python license is included when available in the build environment.\n"
    ).encode("utf-8")
    # Project guide links resolve in the ZIP or name the exact source revision.
    # Preserve all bundled third-party notices and runtime resources byte-for-byte.
    for rel in ("README.md", "README.en.md", *(p for p in guides if p.endswith(".md"))):
        data = entries[rel]
        value = data.read_text(encoding="utf-8") if isinstance(data, Path) else data.decode("utf-8")
        entries[rel] = document_links(rel, value, entries, args.source_revision).encode("utf-8")

    def digest(value):
        return sha(value) if isinstance(value, Path) else hashlib.sha256(value).hexdigest()

    info = {
        "product": "BLAZAR MCP Bridge Portable",
        "version": (ROOT / "VERSION").read_text(encoding="utf-8").strip(),
        "chrome_connector": manifest["version"],
        "wizard_languages": ["ru", "en"],
        "platform": args.platform + " x64",
        "edition": "public unsigned Windows alpha ZIP" if args.public_windows else "private unsigned evaluation ZIP",
        "source_revision": args.source_revision,
        "executable_sha256": sha(exe),
        "qr_sha256": QR_SHA,
        "scope": "local MCP, guided owner-authorized cloud onboarding and external MCP manager; model E2E verified separately",
        "recovery_packaged": args.platform == "Windows",
        "external_manager_languages": ["ru"],
        "contains_personal_configuration": False,
        "requires_github_account": False,
    }
    entries["BUILD-INFO.json"] = (json.dumps(info, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    expected = {name: digest(value) for name, value in entries.items()}
    entries["SHA256SUMS.txt"] = "".join(f"{h}  {name}\n" for name,h in sorted(expected.items())).encode("utf-8")

    prefix = "BLAZAR-Portable/"
    temp = out.with_name(out.name + ".partial")
    if temp.exists():
        raise SystemExit("Unexpected partial archive")
    try:
        with zipfile.ZipFile(temp, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as z:
            for name,value in sorted(entries.items()):
                if isinstance(value, Path):
                    z.write(value, prefix + name)
                else:
                    z.writestr(prefix + name, value)
        with zipfile.ZipFile(temp) as z:
            assert len(z.namelist()) == len(set(z.namelist())) == len(entries)
            assert set(z.namelist()) == {prefix + name for name in entries}
            for name,value in sorted(entries.items()):
                with z.open(prefix+name) as stream:
                    actual = hashlib.file_digest(stream,"sha256").hexdigest()
                assert actual == digest(value), name
            assert z.testzip() is None
        if os.name == "nt":
            temp.rename(out)  # Windows rename refuses an existing destination.
        else:
            os.link(temp, out)
            temp.unlink()
    finally:
        if temp.exists():
            temp.unlink()
    archive_sha = sha(out)
    with out.with_name(out.name+".sha256").open("x", encoding="ascii", newline="\n") as f:
        f.write(archive_sha+"  "+out.name+"\n")
    print(json.dumps({"archive":str(out),"bytes":out.stat().st_size,"sha256":archive_sha,"files":len(entries),"runtime_files":len([n for n in entries if n.startswith("_internal/")]) + (5 if args.platform == "Windows" else 3),"verified":True},ensure_ascii=False))


if __name__ == "__main__":
    main()
