"""BLAZAR Portable: local, value-redacted Git privacy gate (no network).

Validates added lines and new tracked paths, not just .gitignore.
Use from a pre-commit hook (--staged) and a pre-push hook (--pre-push).
This is defense in depth: additional full-history and human checks are
mandatory before public release; do not treat this as proof of clean history.

No matched credential, token, phone, email, host address or file content is
ever printed. A finding prints category and repository-relative pathname only.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import PurePosixPath

DENIED_NAME = re.compile(
    r"(?i)(^|/)(?:\.env(?:\..*)?|id_(?:rsa|ed25519)|"
    r"credentials?(?:[_-].*)?\.(?:json|txt|env)|"
    r"secrets?(?:[_-].*)?\.(?:json|txt|env)|"
    r".*\.(?:dpapi|p12|pfx|pem|key|sqlite|sqlite3|db|log|bak))$"
)
DENIED_DIR = re.compile(
    r"(?i)(^|/)(?:captures?|screenshots?|browser-workspaces?|"
    r"browser-upload-grants?|profiles?|session-data|personal|private-data)/"
)
DENIED_BINARY = re.compile(r"(?i)\.(?:exe|dll|zip|7z|rar|pdf|png|jpg|jpeg|webp|gif|mp4|mov|glb|gltf)$")
PATTERNS = (
    ("api_key", re.compile(rb"\bsk-[A-Za-z0-9_-]{20,}")),
    ("github_token", re.compile(rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}|\bgithub_pat_[A-Za-z0-9_]{30,}")),
    ("aws_key", re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("private_key", re.compile(rb"-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----")),
    ("google_api_key", re.compile(rb"\bAIza[0-9A-Za-z_-]{30,}")),
    ("bearer_token", re.compile(rb"(?i)\bBearer\s+[A-Za-z0-9_+=.\/-]{32,}")),
    ("jwt", re.compile(rb"\beyJ[A-Za-z0-9_-]{18,}\.eyJ[A-Za-z0-9_-]{18,}\.[A-Za-z0-9_-]{12,}")),
    ("account_id", re.compile(rb"\b(?:org-|proj-)[A-Za-z0-9]{18,}")),
    ("tunnel_id", re.compile(rb"\btunnel_[a-f0-9]{32}\b")),
    ("secret_assignment", re.compile(rb"(?i)\b(?:api[_-]?key|access[_-]?token|password|secret)\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{24,}")),
)
EMAIL = re.compile(rb"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
IPV4 = re.compile(rb"(?<![A-Z0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![A-Z0-9.])", re.I)
USER_HOME = re.compile(rb"(?i)[A-Z]:[\\/]+Users[\\/]+([^\\/\s\"']+)")
LINUX_HOME = re.compile(rb"(?i)/(?:home|Users)/([^/\s\"']+)")
PHONE = re.compile(rb"(?<!\d)\+?[1-9]\d{0,2}[- ]?\(?\d{3}\)?[- ]?\d{3}[- ]?\d{2}[- ]?\d{2}(?!\d)")
SAFE_EMAIL_DOMAINS = (b"example.com", b"example.org", b"example.net", b"example.invalid", b"localhost", b"test.invalid", b"invalid.example")
SAFE_USERS = {b"user", b"username", b"yourname", b"test", b"tester", b"alice", b"bob", b"public", b"default", b"wdagutilityaccount"}
SAFE_TEST_TUNNEL = b"tunnel_" + b"0123456789abcdef" * 2


def git(*args: str, input_bytes: bytes | None = None) -> bytes:
    process = subprocess.run(["git", *args], input=input_bytes, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, check=False)
    if process.returncode:
        raise RuntimeError("Cannot verify Git diff (no content shown).")
    return process.stdout


def staged_paths() -> list[str]:
    return [raw.decode("utf-8", "replace") for raw in
            git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split(b"\0") if raw]


def all_committed_paths() -> list[str]:
    return [raw.decode("utf-8", "replace") for raw in git("ls-files", "-z").split(b"\0") if raw]


def added_lines(patch: bytes):
    """Yield (path, added line) from a Git --unified=0 patch."""
    filename = ""
    for line in patch.splitlines():
        if line.startswith(b"+++ b/"):
            filename = line[6:].decode("utf-8", "replace")
        elif line.startswith(b"+++ /dev/null"):
            filename = ""
        elif line.startswith(b"+") and not line.startswith(b"+++"):
            yield filename, line[1:]


def matches(line: bytes):
    """Check only changed text; never expose or store match values."""
    for category, expression in PATTERNS:
        for item in expression.finditer(line):
            if category == "tunnel_id" and item.group(0) == SAFE_TEST_TUNNEL:
                continue
            yield category
            break
    for email in EMAIL.finditer(line):
        domain = email.group(0).lower().rsplit(b"@", 1)[-1]
        if domain not in SAFE_EMAIL_DOMAINS:
            yield "email_or_contact"
            break
    for match in IPV4.finditer(line):
        try:
            ip = ipaddress.ip_address(match.group(0).decode("ascii"))
        except ValueError:
            continue
        if ip.is_global:
            yield "public_network_address"
            break
    for match in USER_HOME.finditer(line):
        if match.group(1).lower() not in SAFE_USERS:
            yield "local_username_path"
            break
    for match in LINUX_HOME.finditer(line):
        if match.group(1).lower() not in SAFE_USERS:
            yield "unix_username_path"
            break
    # SHA-256 lockfile tokens are public digests, not telephone numbers.
    phone_line = re.sub(rb"(?<!\S)--hash=sha256:[a-f0-9]{64}(?=\s|$)", b"", line)
    if PHONE.search(phone_line):
        yield "phone_number"


def inspect(paths: list[str], patch: bytes):
    from collections import defaultdict
    flagged = defaultdict(set)
    for path in paths:
        name = path.replace("\\", "/")
        if DENIED_NAME.search(name) or DENIED_DIR.search(name):
            flagged[name].add("forbidden_private_path")
        if DENIED_BINARY.search(name):
            flagged[name].add("new_binary_requires_manual_review")
    for path, line in added_lines(patch):
        if not path:
            continue
        for reason in matches(line):
            flagged[path].add(reason)
    return [{"path": name[:130], "reasons": sorted(values)} for name, values in sorted(flagged.items())]


def commit_metadata(from_sha: str, to_sha: str) -> list[str]:
    # Validate that new Git commit author identities are pseudonymous. Already
    # published historical metadata is a distinct, audited release gate.
    refs = git("log", "--format=%ae|%ce", f"{from_sha}..{to_sha}").decode("utf-8", "replace").splitlines()
    bad = []
    for row in refs:
        for mail in row.split("|"):
            m = mail.lower()
            if m and not (m.endswith("@users.noreply.github.com") or
                          m.endswith("@noreply.github.com") or
                          m.endswith(".invalid") or m.endswith("@invalid.example")):
                bad.append("new_git_author_email")
    return sorted(set(bad))


def scan_staged():
    return inspect(staged_paths(), git("diff", "--cached", "--no-ext-diff", "--unified=0", "--binary"))


def scan_push(stdin):
    findings = []
    for record in stdin:
        columns = record.strip().split()
        if len(columns) != 4:
            continue
        local_ref, local_sha, _, remote_sha = columns
        if local_sha == "0" * len(local_sha):
            continue  # deletion
        if remote_sha == "0" * len(remote_sha):
            raise RuntimeError("New branch needs an explicit full-diff privacy audit before push.")
        patch = git("diff", "--no-ext-diff", "--unified=0", remote_sha, local_sha)
        names = [raw.decode("utf-8", "replace") for raw in
                 git("diff", "--name-only", "--diff-filter=ACMR", "-z", remote_sha, local_sha).split(b"\0") if raw]
        findings.extend(inspect(names, patch))
        if commit_metadata(remote_sha, local_sha):
            findings.append({"path": "<Git commit metadata>", "reasons": ["new_git_author_email"]})
    return findings


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--staged", action="store_true")
    parser.add_argument("--pre-push", action="store_true")
    args = parser.parse_args()
    if args.staged == args.pre_push:
        parser.error("choose --staged or --pre-push")
    try:
        problems = scan_staged() if args.staged else scan_push(sys.stdin)
        if problems:
            print("BLAZAR_GIT_PRIVACY_BLOCKED " + json.dumps(problems, ensure_ascii=False))
            return 1
        print("BLAZAR_GIT_PRIVACY_PASS (no matched values displayed)")
        return 0
    except Exception as exc:
        print("BLAZAR_GIT_PRIVACY_BLOCKED: verification error (no contents shown)", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
