"""Usage: python -m codex_tasks --state-dir PATH COMMAND ..."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .core import TaskError, TaskStore, MAX_PROMPT_BYTES, _no_links


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BLAZAR: isolated Codex task → diff → explicit approval")
    parser.add_argument("--state-dir", required=True, help="Dedicated task directory outside source repositories")
    sub = parser.add_subparsers(dest="command", required=True)
    prepare = sub.add_parser("prepare", help="Create one detached worktree; do not run Codex yet")
    prepare.add_argument("--repo", required=True)
    prepare.add_argument("--task-id", required=True)
    prepare.add_argument("--prompt-file", required=True)
    prepare.add_argument("--write", action="store_true", help="Explicitly allow workspace-write only in task worktree")
    for name in ("run", "status", "recover", "cancel", "review", "diff", "apply"):
        item = sub.add_parser(name)
        item.add_argument("task_id")
        if name == "run":
            item.add_argument("--codex-bin", default="codex", help="Native Codex executable; no .cmd/.bat shell shim")
            item.add_argument("--windows-sandbox", choices=("elevated", "unelevated"),
                              help="Native Windows requires explicit unelevated; elevated remains an owner-controlled gate")
        elif name == "apply":
            item.add_argument("--review-hash", required=True)
            item.add_argument("--confirm", action="store_true")
    args = parser.parse_args(argv)
    try:
        store = TaskStore(args.state_dir)
        if args.command == "prepare":
            path = Path(args.prompt_file)
            _no_links(path)
            if path.stat().st_size > MAX_PROMPT_BYTES:
                raise TaskError("Prompt exceeds 512 KiB")
            result = store.prepare(args.repo, args.task_id, path.read_text(encoding="utf-8"), write=args.write)
        elif args.command == "run":
            result = store.run(args.task_id, codex_command=[args.codex_bin],
                               windows_sandbox=args.windows_sandbox)
        elif args.command in {"status", "recover"}:
            result = store.status(args.task_id, recover=args.command == "recover")
        elif args.command == "cancel":
            result = store.cancel(args.task_id)
        elif args.command == "review":
            result = store.review(args.task_id)
        elif args.command == "diff":
            sys.stdout.buffer.write(store.diff(args.task_id))
            return 0
        else:
            result = store.apply(args.task_id, args.review_hash, confirm=args.confirm)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.command == "run" and result["status"] != "needs_review":
            return 2
        return 0
    except (TaskError, OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
