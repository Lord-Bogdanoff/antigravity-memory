"""Incremental, locked, byte-offset, bounded-chunk, secret-scrubbed Antigravity transcript indexer."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

CODE_ROOT = Path(__file__).resolve().parents[1]
ROOT = Path(
    os.environ.get("ANTIGRAVITY_MEMORY_ROOT")
    or os.environ.get("AGENT_BRAIN_ROOT")
    or CODE_ROOT
)
for _p in (str(CODE_ROOT), str(ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from antigravity_memory.file_lock import exclusive_file_lock
from antigravity_memory.redactor import (
    infer_scope,
    is_denied_path,
    load_redaction_config,
    scrub_text,
    stable_project_scope,
)
from antigravity_memory.store import MemoryStore

_META_BLOCK_RE = re.compile(
    r"<(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>[\s\S]*?</(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE)>"
)
_USER_REQ_TAG_RE = re.compile(r"</?USER_REQUEST>")
_EXIT_CODE_RE = re.compile(r"Command exited with code (\d+)")

TARGET_CHUNK_CHARS = 3200
MAX_FRAGMENT_CHARS = 2800
MAX_LOG_BYTES = 1_048_576


def _clean_turn_text(text: str) -> str:
    cleaned = _META_BLOCK_RE.sub("", text or "")
    cleaned = _USER_REQ_TAG_RE.sub("", cleaned)
    return cleaned.strip()


_SKIP_TOOL_NAMES = frozenset({"update_focus", "update_steps"})


def _extract_tool_call_names(obj: dict) -> list[str]:
    tool_calls = obj.get("tool_calls")
    if not isinstance(tool_calls, list):
        return []
    names: list[str] = []
    for tc in tool_calls:
        if not isinstance(tc, dict):
            continue
        raw_name = str(tc.get("name") or "").strip()
        if not raw_name:
            continue
        if raw_name == "call_mcp_tool":
            args = tc.get("args") or {}
            if isinstance(args, dict):
                mcp_name = str(args.get("ToolName") or args.get("ServerName") or "tool").strip().strip('"')
                names.append(f"mcp:{mcp_name}")
            else:
                names.append("mcp:tool")
        else:
            names.append(raw_name)
    return names


def _summarize_tool_step(obj: dict, inferred_name: str | None = None) -> str | None:
    """Extract a compact <=120-char terminal verification marker; never invent 'ok' or '[tool:GENERIC]'."""
    st = str(obj.get("type") or "")
    if st in ("USER_INPUT", "PLANNER_RESPONSE", "SYSTEM_MESSAGE", "CHECKPOINT"):
        return None
    raw_name = str(obj.get("tool_name") or obj.get("name") or inferred_name or "").strip()
    if not raw_name or raw_name.upper() == "GENERIC" or raw_name in _SKIP_TOOL_NAMES:
        return None
    status = str(obj.get("status") or "").strip().lower()
    raw_out = str(obj.get("output") or obj.get("content") or obj.get("error") or "")

    if status in ("pending", "running", "queued", "in_progress"):
        return None
    if status in ("canceled", "cancelled"):
        return f"[tool:{raw_name} canceled]"
    exit_code = obj.get("exit_code")
    if isinstance(exit_code, int):
        return f"[tool:{raw_name} exit={exit_code}]"
    m = _EXIT_CODE_RE.search(raw_out[:400])
    if m:
        return f"[tool:{raw_name} exit={m.group(1)}]"
    if "error" in status or "fail" in status or obj.get("error"):
        err_snip = " ".join(scrub_text(str(obj.get("error") or raw_out[:80])).split())[:80]
        return f"[tool:{raw_name} error: {err_snip}]"
    if status in ("done", "completed", "success", "succeeded", "ok"):
        return f"[tool:{raw_name} ok]"
    return None


def _split_long_turn(turn: dict, max_chars: int = MAX_FRAGMENT_CHARS) -> list[dict]:
    """Split oversized individual turns into ordered fragments so long-turn tails are never truncated away."""
    text = turn["text"]
    if len(text) <= max_chars:
        return [turn]
    frags: list[dict] = []
    pos = 0
    part = 1
    while pos < len(text):
        end = min(pos + max_chars, len(text))
        if end < len(text):
            nl = text.rfind("\n", pos + max_chars // 2, end)
            if nl > pos:
                end = nl
        seg = text[pos:end].strip()
        if seg:
            frags.append({**turn, "text": seg, "part": part})
            part += 1
        pos = end
    return frags


def _extract_turns_incremental(
    transcript_path: Path,
    min_step_index: int,
    byte_offset: int = 0,
) -> tuple[int, int, list[dict]]:
    file_size = transcript_path.stat().st_size
    seek_pos = byte_offset if 0 <= byte_offset <= file_size else 0
    max_idx = min_step_index
    turns: list[dict] = []
    pending_tools: list[str] = []

    with transcript_path.open("rb") as f:
        if seek_pos > 0:
            f.seek(seek_pos)
        new_offset = seek_pos
        while True:
            raw_bytes = f.readline()
            if not raw_bytes:
                break
            if not raw_bytes.endswith(b"\n"):
                break
            new_offset = f.tell()
            raw_line = raw_bytes.decode("utf-8", errors="replace").strip()
            if not raw_line:
                continue
            try:
                obj = json.loads(raw_line)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            step_idx = obj.get("step_index")
            if not isinstance(step_idx, int):
                continue
            if step_idx > max_idx:
                max_idx = step_idx
            step_type = obj.get("type")
            if step_idx <= min_step_index:
                if step_type == "PLANNER_RESPONSE":
                    pending_tools.extend(_extract_tool_call_names(obj))
                elif step_type not in ("USER_INPUT", "SYSTEM_MESSAGE", "CHECKPOINT") and pending_tools:
                    pending_tools.pop(0)
                continue

            if step_type == "PLANNER_RESPONSE":
                pending_tools.extend(_extract_tool_call_names(obj))
            if step_type in ("USER_INPUT", "PLANNER_RESPONSE"):
                content = obj.get("content")
                if not isinstance(content, str):
                    continue
                cleaned_text = _clean_turn_text(content)
                if not cleaned_text:
                    continue
                role = "user" if step_type == "USER_INPUT" else "assistant"
                base_turn = {
                    "step_index": step_idx,
                    "role": role,
                    "created_at": str(obj.get("created_at") or ""),
                    "text": cleaned_text,
                }
                turns.extend(_split_long_turn(base_turn))
            elif step_type not in ("SYSTEM_MESSAGE", "CHECKPOINT"):
                inferred = pending_tools.pop(0) if pending_tools else None
                marker = _summarize_tool_step(obj, inferred_name=inferred)
                if marker:
                    turns.append(
                        {
                            "step_index": step_idx,
                            "role": "tool",
                            "created_at": str(obj.get("created_at") or ""),
                            "text": marker,
                        }
                    )

    return max_idx, new_offset, turns


def _chunk_turns(turns: list[dict], target_chars: int = TARGET_CHUNK_CHARS) -> list[list[dict]]:
    """Split turns/fragments into coherent <=3,500-char chunks fitting cleanly in the embedding window."""
    chunks: list[list[dict]] = []
    cur: list[dict] = []
    cur_len = 0
    for t in turns:
        tlen = len(t["text"]) + 48
        if cur and (cur_len + tlen > target_chars):
            chunks.append(cur)
            cur = []
            cur_len = 0
        cur.append(t)
        cur_len += tlen
    if cur:
        chunks.append(cur)
    return chunks


def index_one(conversation_id: str, transcript_path: Path, cwd: str, store: MemoryStore) -> dict:
    """Locked incremental transcript indexing safe against concurrent Stop & consolidate calls."""
    cfg = store.redaction_cfg
    if is_denied_path(cwd, cfg) or is_denied_path(str(transcript_path), cfg):
        return {"skipped": "denied_path"}
    if not transcript_path.exists():
        return {"skipped": "missing_transcript"}

    with exclusive_file_lock(store.cache_dir / "indexer.lock"):
        last_idx, last_offset, stored_path, stored_cwd = store.get_cursor_state(conversation_id)
        sticky_scope = store.get_cursor_scope(conversation_id)
        effective_cwd = (cwd or "").strip() or stored_cwd
        # Reset byte_offset if switching files (e.g. transcript.jsonl -> transcript_full.jsonl)
        seek_offset = last_offset if stored_path == str(transcript_path) else 0
        max_idx, new_offset, turns = _extract_turns_incremental(transcript_path, last_idx, seek_offset)
        conv_private = (sticky_scope == "private_ops") or (infer_scope("", effective_cwd, cfg) == "private_ops")
        if not turns:
            if max_idx > last_idx or new_offset != last_offset or stored_path != str(transcript_path):
                store.set_cursor(
                    conversation_id,
                    str(transcript_path),
                    max_idx,
                    byte_offset=new_offset,
                    cwd=effective_cwd,
                    scope="private_ops" if conv_private else None,
                )
            return {"indexed": 0, "last_step_index": max_idx}

        first_user = next((t["text"] for t in turns if t["role"] == "user"), "")
        title_hint = scrub_text(
            first_user.splitlines()[0][:80] if first_user else f"Antigravity session {conversation_id[:8]}"
        )
        base_title = f"Session {conversation_id[:8]}: {title_hint}"

        chunks = _chunk_turns(turns, target_chars=TARGET_CHUNK_CHARS)
        prepared_chunks: list[tuple[int, list[dict], str, str]] = []
        for ch_idx, ch_turns in enumerate(chunks):
            if not any(t["role"] in ("user", "assistant") for t in ch_turns):
                continue
            first_ts = ch_turns[0]["created_at"] or datetime.now(timezone.utc).replace(microsecond=0).isoformat()
            rendered: list[str] = []
            for t in ch_turns:
                if t["role"] == "tool":
                    rendered.append(t["text"])
                else:
                    cleaned = scrub_text(t["text"])
                    part_suffix = f" part {t['part']}" if t.get("part") else ""
                    rendered.append(f"**{t['role']}** (step {t['step_index']}{part_suffix}):\n{cleaned}")
            body = "\n\n".join(rendered)
            if infer_scope(body, effective_cwd, cfg) == "private_ops":
                conv_private = True
            prepared_chunks.append((ch_idx, ch_turns, first_ts, body))

        if conv_private:
            store.promote_conversation_scope(conversation_id, "private_ops")

        indexed_count = 0
        last_doc_id = ""
        last_scope = "private_ops" if conv_private else (stable_project_scope(effective_cwd, cfg) if effective_cwd else "global")

        for ch_idx, ch_turns, first_ts, body in prepared_chunks:
            scope = "private_ops" if conv_private else last_scope
            part_tag = f":p{ch_idx}" if len(chunks) > 1 and ch_turns[0]["step_index"] == ch_turns[-1]["step_index"] else ""
            doc_id = f"agy:{conversation_id[:12]}:{ch_turns[0]['step_index']}-{ch_turns[-1]['step_index']}{part_tag}"
            ok = store.upsert_document(
                doc_id=doc_id,
                path=str(transcript_path),
                title=base_title,
                body=body,
                source="antigravity",
                trust_tier="agent_local",
                scope=scope,
                valid_from=first_ts,
                valid_to=None,
                evergreen=False,
            )
            if ok:
                indexed_count += 1
            last_doc_id = doc_id
            last_scope = scope

        store.set_cursor(
            conversation_id,
            str(transcript_path),
            max_idx,
            byte_offset=new_offset,
            cwd=effective_cwd,
            scope="private_ops" if conv_private else last_scope,
        )
        return {
            "indexed": indexed_count,
            "chunks": len(chunks),
            "doc_id": last_doc_id,
            "turns": len(turns),
            "last_step_index": max_idx,
            "scope": last_scope,
        }


def _rotate_log_serialized(cache_dir: Path) -> None:
    log_path = cache_dir / "indexer.log"
    try:
        if log_path.exists() and log_path.stat().st_size > MAX_LOG_BYTES:
            backup = log_path.with_suffix(".log.1")
            if backup.exists():
                backup.unlink()
            log_path.rename(backup)
    except Exception:
        pass


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--conversation-id", required=True)
    parser.add_argument("--transcript-path", required=True)
    parser.add_argument("--cwd", default="")
    args = parser.parse_args()

    cache_dir = Path(
        os.environ.get("ANTIGRAVITY_MEMORY_CACHE_DIR")
        or os.environ.get("AGENT_BRAIN_CACHE_DIR")
        or Path.home() / ".cache" / "antigravity-memory"
    )
    cache_dir.mkdir(parents=True, exist_ok=True)
    store = MemoryStore(root_dir=ROOT, cache_dir=cache_dir)
    res = index_one(args.conversation_id, Path(args.transcript_path), args.cwd, store)
    _rotate_log_serialized(cache_dir)
    print(json.dumps(res))


if __name__ == "__main__":
    main()
