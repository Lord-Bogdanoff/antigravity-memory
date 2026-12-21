"""Concurrency-safe PostToolUse hook on read_file|view_file: tracks successful SKILL.md views."""

from __future__ import annotations

import errno
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]
    import msvcrt

_RETRY_ERRNOS = frozenset({errno.EACCES, errno.EDEADLK, 13, 36})
_RETRY_WINERRORS = frozenset({33, 36})


def _atomic_write(path: Path, text: str) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".skill_usage.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def main() -> None:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            sys.stdout.write("{}")
            return
        payload = json.loads(raw)
        if not isinstance(payload, dict) or payload.get("error"):
            sys.stdout.write("{}")
            return
        tool_call = payload.get("toolCall") or {}
        args = tool_call.get("args") or {}
        path_str = str(args.get("Path") or args.get("path") or "").strip()
        norm_path = path_str.replace("\\", "/")
        if not norm_path.endswith("/SKILL.md"):
            sys.stdout.write("{}")
            return

        skill_name = Path(norm_path).parent.name
        if not skill_name:
            sys.stdout.write("{}")
            return

        cache_dir = Path(
            os.environ.get("ANTIGRAVITY_MEMORY_CACHE_DIR")
            or os.environ.get("AGENT_BRAIN_CACHE_DIR")
            or Path.home() / ".cache" / "antigravity-memory"
        )
        cache_dir.mkdir(parents=True, exist_ok=True)
        lock_path = cache_dir / "skill_usage.lock"
        usage_path = cache_dir / "skill_usage.json"

        with lock_path.open("a+b") as lf:
            if fcntl is not None:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            else:
                lf.seek(0, os.SEEK_END)
                if lf.tell() == 0:
                    lf.write(b"\0")
                    lf.flush()
                while True:
                    lf.seek(0)
                    try:
                        msvcrt.locking(lf.fileno(), msvcrt.LK_NBLCK, 1)
                        break
                    except OSError as exc:
                        winerr = getattr(exc, "winerror", None)
                        if exc.errno in _RETRY_ERRNOS or winerr in _RETRY_WINERRORS:
                            time.sleep(0.02)
                            continue
                        raise
            try:
                data: dict = {}
                if usage_path.exists():
                    try:
                        parsed = json.loads(usage_path.read_text(encoding="utf-8"))
                        if isinstance(parsed, dict):
                            data = parsed
                        else:
                            sys.stdout.write("{}")
                            return
                    except Exception:
                        # Preserve existing file on parse error instead of wiping history
                        sys.stdout.write("{}")
                        return
                entry = data.get(skill_name) or {"views": 0, "path": path_str}
                entry["views"] = int(entry.get("views", 0)) + 1
                entry["last_viewed_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
                entry["path"] = path_str
                data[skill_name] = entry
                _atomic_write(usage_path, json.dumps(data, indent=2, sort_keys=True))
            finally:
                if fcntl is not None:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
                else:
                    lf.seek(0)
                    try:
                        msvcrt.locking(lf.fileno(), msvcrt.LK_UNLCK, 1)
                    except OSError:
                        pass
    except Exception:
        pass
    sys.stdout.write("{}")


if __name__ == "__main__":
    main()
