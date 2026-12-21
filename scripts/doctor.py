#!/usr/bin/env python3
"""Non-destructive diagnostic and drift guard for Antigravity Memory."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(
    os.environ.get("ANTIGRAVITY_MEMORY_ROOT")
    or os.environ.get("AGENT_BRAIN_ROOT")
    or Path(__file__).resolve().parents[1]
)
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from antigravity_memory.redactor import scrub_text  # noqa: E402

VENV_PY = ROOT / ".venv" / ("Scripts" if os.name == "nt" else "bin") / ("python.exe" if os.name == "nt" else "python")
PYTHON_BIN = str(VENV_PY) if VENV_PY.exists() else sys.executable


def _mcp_rpc(proc: subprocess.Popen[str], req: dict[str, Any]) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(req) + "\n")
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"MCP process terminated prematurely: {err[:400]}")
        msg = json.loads(line)
        if msg.get("id") == req.get("id"):
            return msg


def _start_mcp(script_path: Path, extra_env: dict[str, str]) -> subprocess.Popen[str]:
    env = {**os.environ, "ANTIGRAVITY_MEMORY_ROOT": str(ROOT), **extra_env}
    return subprocess.Popen(
        [PYTHON_BIN, str(script_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )


def _check_runtime() -> tuple[bool, str]:
    import mcp  # noqa: F401
    import model2vec  # noqa: F401
    import sqlite_vec  # noqa: F401

    assert sys.version_info >= (3, 10), f"Expected Python 3.10+, got {sys.version}"
    conn = sqlite3.connect(":memory:")
    conn.enable_load_extension(True)
    sqlite_vec.load(conn)
    conn.enable_load_extension(False)
    conn.close()

    cache_dir = Path(
        os.environ.get("ANTIGRAVITY_MEMORY_CACHE_DIR")
        or os.environ.get("AGENT_BRAIN_CACHE_DIR")
        or Path.home() / ".cache" / "antigravity-memory"
    )
    hf_cache = cache_dir / "hf_cache"
    cache_note = "offline model cached" if (hf_cache.exists() and any(hf_cache.iterdir())) else "model will download on first embed"
    return True, f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}, sqlite-vec, model2vec, mcp OK ({cache_note})"


def _check_memory_mcp() -> tuple[bool, str]:
    srv = ROOT / "antigravity_memory" / "server.py"
    p_full = _start_mcp(srv, {"ANTIGRAVITY_MEMORY_ACCESS_MODE": "full"})
    try:
        init = _mcp_rpc(
            p_full,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "doctor", "version": "1.0"}},
            },
        )
        assert "tools" in init["result"]["capabilities"]
        p_full.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
        p_full.stdin.flush()
        tools_full = {
            t["name"]
            for t in _mcp_rpc(p_full, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})["result"]["tools"]
        }
        for req_t in ("memory_search", "session_search", "memory_get", "memory_recent", "context_pack", "memory_add", "memory_patch", "memory_propose", "memory_revoke", "skill_propose", "skill_apply"):
            assert req_t in tools_full, f"Missing tool in full mode: {req_t}"
    finally:
        p_full.terminate()
        p_full.wait(timeout=5)

    p_ro = _start_mcp(srv, {"ANTIGRAVITY_MEMORY_ACCESS_MODE": "ro"})
    try:
        _mcp_rpc(
            p_ro,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "doctor-ro", "version": "1.0"}},
            },
        )
        p_ro.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + "\n")
        p_ro.stdin.flush()
        tools_ro = {
            t["name"]
            for t in _mcp_rpc(p_ro, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})["result"]["tools"]
        }
        assert "memory_add" not in tools_ro and "memory_revoke" not in tools_ro, "Write tools leaked into read-only mode"
        sr = _mcp_rpc(
            p_ro,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "memory_search", "arguments": {"query": "private_ops secret internal", "limit": 8}}},
        )
        txt = "".join(c.get("text", "") for c in sr["result"].get("content", []))
        parsed = json.loads(txt) if txt.strip().startswith("{") else {"results": []}
        leaks = [r for r in parsed.get("results", []) if r.get("scope") == "private_ops"]
        assert not leaks, f"Read-only mode returned {len(leaks)} private_ops hit(s)"
    finally:
        p_ro.terminate()
        p_ro.wait(timeout=5)

    return True, f"full={len(tools_full)} tools, ro={len(tools_ro)} tools, 0 private_ops leaks"


def _check_hooks() -> tuple[bool, str]:
    hooks_dir = ROOT / "plugins" / "antigravity-memory" / "hooks"
    ss = hooks_dir / "session_start.py"
    o1 = subprocess.check_output([PYTHON_BIN, str(ss)], input=b"{}")
    o2 = subprocess.check_output([PYTHON_BIN, str(ss)], input=b"{}")
    assert o1 == o2, "SessionStart output is non-deterministic"
    msg = json.loads(o1)["injectSteps"][0]["systemMessage"]["systemMessage"]
    bcount = len(msg.encode("utf-8"))
    assert bcount <= 2600, f"SessionStart exceeded 2600 bytes: {bcount}"
    assert "Evergreen index" in msg and "memory_search" in msg, "SessionStart missing expected manifest index"

    sh = hooks_dir / "stop_hook.py"
    t0 = time.monotonic()
    sh_out = subprocess.check_output([PYTHON_BIN, str(sh)], input=b"")
    ms = (time.monotonic() - t0) * 1000.0
    assert sh_out.strip() == b"{}", f"Unexpected stop_hook empty output: {sh_out!r}"
    assert ms < 500.0, f"stop_hook empty-stdin took too long: {ms:.1f}ms"
    return True, f"SessionStart deterministic ({bcount}B), Stop hook ({ms:.0f}ms)"


def _check_vault_and_db() -> tuple[bool, str]:
    vault_dir = ROOT / "vault"
    unscrubbed: list[str] = []
    md_count = 0
    if vault_dir.exists():
        for md in sorted(vault_dir.rglob("*.md")):
            md_count += 1
            raw = md.read_text(encoding="utf-8", errors="replace")
            if scrub_text(raw) != raw:
                unscrubbed.append(str(md.relative_to(ROOT)))
    assert not unscrubbed, f"Unscrubbed potential secrets in vault: {unscrubbed}"

    cache_dir = Path(
        os.environ.get("ANTIGRAVITY_MEMORY_CACHE_DIR")
        or os.environ.get("AGENT_BRAIN_CACHE_DIR")
        or Path.home() / ".cache" / "antigravity-memory"
    )
    idx_db = cache_dir / "index.db"
    if idx_db.exists():
        conn = sqlite3.connect(str(idx_db), timeout=5.0)
        try:
            ic = conn.execute("PRAGMA integrity_check").fetchone()[0]
            assert ic == "ok", f"index.db integrity_check failed: {ic}"
            dup_id = conn.execute(
                "SELECT COUNT(*) FROM (SELECT id, COUNT(*) c FROM documents WHERE valid_to IS NULL GROUP BY id HAVING c > 1)"
            ).fetchone()[0]
            assert dup_id == 0, f"Found {dup_id} duplicate active document IDs in index.db"
            active_docs = conn.execute("SELECT COUNT(*) FROM documents WHERE valid_to IS NULL").fetchone()[0]
            db_note = f"index.db ok ({active_docs} active, 0 dup IDs)"
        finally:
            conn.close()
    else:
        db_note = "index.db not created yet (lazy)"

    return True, f"{md_count} vault .md clean (0 secrets); {db_note}"


def _check_consolidate_dry_run() -> tuple[bool, str]:
    cscript = ROOT / "scripts" / "consolidate.py"
    out = subprocess.check_output([PYTHON_BIN, str(cscript), "--dry-run"], text=True, timeout=20)
    data = json.loads(out)
    assert data.get("dry_run") is True and "status" in data, f"Unexpected consolidate --dry-run output: {out[:200]}"
    return True, f"dry_run OK (transcripts={data.get('discovered_transcripts')}, pending={data.get('pending_transcript_updates')})"


def run_all() -> dict[str, Any]:
    checks = [
        ("runtime_deps", _check_runtime),
        ("memory_mcp", _check_memory_mcp),
        ("hooks", _check_hooks),
        ("vault_and_db", _check_vault_and_db),
        ("consolidate_dry_run", _check_consolidate_dry_run),
    ]
    results: list[dict[str, Any]] = []
    failures = 0
    for name, fn in checks:
        t0 = time.monotonic()
        try:
            ok, detail = fn()
        except Exception as exc:
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        if not ok:
            failures += 1
        results.append(
            {
                "check": name,
                "status": "PASS" if ok else "FAIL",
                "ms": round((time.monotonic() - t0) * 1000.0, 1),
                "detail": detail,
            }
        )
    return {"overall": "PASS" if failures == 0 else "FAIL", "failures": failures, "checks": results}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Antigravity Memory diagnostics.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON report.")
    args = parser.parse_args()

    report = run_all()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for c in report["checks"]:
            print(f"[{c['status']}] {c['check']} ({c['ms']}ms): {c['detail']}")
        print(f"OVERALL: {report['overall']} (failures={report['failures']})")
    return 0 if report["failures"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
