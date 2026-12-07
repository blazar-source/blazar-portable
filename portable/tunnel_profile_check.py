"""Read-only, fail-closed OpenAI tunnel-client profile discovery and doctor checks.

Only a BLAZAR-installed, SHA-256 verified official tunnel-client is executed.
No profile YAML is read, written or displayed. No runtime credential is
accessed by BLAZAR; the external official CLI may read its own references.
Never return CLI stdout/stderr, paths, URLs, credentials or arbitrary values.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import subprocess
from typing import Callable

PROFILE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z")
SAFE_CHECK_NAMES = frozenset({
    "control_plane_api_key", "config_source", "profile_load",
    "mcp_command", "mcp_stdio", "mcp_server_url", "mcp_probe",
    "control_plane_tunnel_id", "control_plane_connection"
})
MAX_STDOUT = 128 * 1024


def _result(state: str, name: str, *, found: bool = False,
            checked: bool = False, passed: bool = False,
            other_profiles: int = 0, missing_key: bool = False,
            failed_checks: list[str] | None = None) -> dict:
    return {
        "state": state,
        "profile": name,
        "found": found,
        "doctor_checked": checked,
        "doctor_pass": passed,
        "other_profile_count": other_profiles,
        "needs_runtime_key": missing_key,
        "failed_checks": failed_checks if failed_checks is not None else [],
        "model_e2e": "NOT_RUN",
        "chatgpt_connected": False,
        # Profile inspection alone never verifies tunnel ID against the form.
        "tunnel_id_verified": False,
    }


def _invoke(runner: Callable, args: list[str], seconds: int, runtime_key: str | None = None):
    import os
    from .tunnel_lifecycle import sanitized_environment
    env = sanitized_environment()
    # Do NOT accidentally inherit the developer's Personal Bridge credential.
    # This profile runs only with its own owner-enrolled key, if any.
    for name in ("CONTROL_PLANE_API_KEY", "OPENAI_API_KEY", "OPENAI_ADMIN_KEY"):
        env.pop(name, None)
    if runtime_key is not None:
        env["CONTROL_PLANE_API_KEY"] = runtime_key
    try:
        # Capture output only to parse the documented JSON envelope. Never log
        # exception str, environment, CLI stderr or metadata on failure.
        return runner(args, capture_output=True, text=True, timeout=seconds,
                      check=False, env=env,
                      **({'creationflags': subprocess.CREATE_NO_WINDOW}
                         if os.name == 'nt' else {}))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def inspect_official_profile(executable: str, expected_profile: str,
                             *, runner: Callable = subprocess.run,
                             profile_dir: Path | None = None,
                             runtime_key: str | None = None) -> dict:
    """Inspect one deterministic profile, never reuse other unrelated profiles.

    profile_dir is a testing/administrative internal-only argument. Browser
    requests must not be allowed to supply a directory, executable or name.
    """
    if not PROFILE_PATTERN.fullmatch(expected_profile):
        return _result("INVALID_PROFILE", "invalid")
    if not isinstance(executable, str) or not executable or not Path(executable).is_file():
        return _result("CLIENT_MISSING", expected_profile)
    extra = ["--profile-dir", str(profile_dir)] if profile_dir is not None else []
    listed = _invoke(runner, [executable, "profiles", "list", "--json", *extra], 12)
    if listed is None or listed.returncode != 0 or len(listed.stdout or "") > MAX_STDOUT:
        return _result("DISCOVERY_FAILED", expected_profile)
    try:
        entries = json.loads(listed.stdout)
        if not isinstance(entries, list) or len(entries) > 256:
            raise ValueError("unexpected list")
        names = []
        for obj in entries:
            if not isinstance(obj, dict) or not isinstance(obj.get("name"), str):
                raise ValueError("unexpected item")
            name = obj["name"]
            if not PROFILE_PATTERN.fullmatch(name) or name in names:
                raise ValueError("unexpected profile name")
            names.append(name)
    except (ValueError, TypeError):
        return _result("DISCOVERY_FAILED", expected_profile)
    others = len(names) - int(expected_profile in names)
    if expected_profile not in names:
        return _result("PROFILE_MISSING", expected_profile, other_profiles=others)
    doctor = _invoke(runner, [executable, "doctor", "--profile", expected_profile,
                              "--explain", "--json", *extra], 25, runtime_key=runtime_key)
    if doctor is None or len(doctor.stdout or "") > MAX_STDOUT:
        return _result("DOCTOR_UNAVAILABLE", expected_profile,found=True,other_profiles=others)
    try:
        result = json.loads(doctor.stdout)
        if not isinstance(result, dict):
            raise ValueError("bad doctor JSON")
        raw = result.get("failed_checks")
        if raw is not None:
            # Older official tunnel-client releases report only failed_checks.
            if not isinstance(raw, list) or len(raw)>100:
                raise ValueError("invalid legacy doctor checks")
            missing_key = "control_plane_api_key" in raw
            failed_checks = sorted(set(i for i in raw if isinstance(i,str) and i in SAFE_CHECK_NAMES))
            if raw and not failed_checks:
                failed_checks = ["other"]
            clean = not raw
        else:
            # Official tunnel-client v0.0.21: result="ok", checks=[{id,
            # status, summary}, ...]. Never surface summary/next/evidence.
            checks = result.get("checks")
            if not isinstance(checks, list) or not 1 <= len(checks) <= 100:
                raise ValueError("invalid official doctor checks")
            states = {}
            failed_checks = []
            for item in checks:
                if not isinstance(item, dict):
                    raise ValueError("invalid official doctor check")
                cid, status = item.get("id"), item.get("status")
                if (not isinstance(cid, str) or not 1 <= len(cid) <= 128
                        or not isinstance(status, str) or cid in states):
                    raise ValueError("invalid official doctor identity")
                states[cid] = status
                if status not in {"PASS", "SKIP"}:
                    failed_checks.append(cid if cid in SAFE_CHECK_NAMES else "other")
            # Refuse to call doctor PASS if credential, source or profile
            # integrity checks are missing, skipped or failed.
            essential = {"control_plane_api_key", "config_source", "profile_load"}
            for cid in essential:
                if states.get(cid) != "PASS":
                    failed_checks.append(cid)
            missing_key = states.get("control_plane_api_key") != "PASS"
            failed_checks = sorted(set(failed_checks))
            clean = not failed_checks
        passed = (doctor.returncode == 0 and
                  str(result.get("result","")).lower() in {"pass","ok","success"} and
                  clean)
    except (ValueError, TypeError):
        return _result("DOCTOR_UNAVAILABLE", expected_profile,found=True,other_profiles=others)
    return _result("DOCTOR_PASS" if passed else
                   ("NEEDS_RUNTIME_KEY" if missing_key else "DOCTOR_FAILED"),
                   expected_profile, found=True, checked=True, passed=passed,
                   missing_key=missing_key, other_profiles=others, failed_checks=failed_checks)
