"""Markdown-canonical + derived SQLite FTS5/sqlite-vec RRF memory store with Hermes RO federation."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import sqlite3
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

import numpy as np

from .file_lock import exclusive_file_lock
from .redactor import (
    contains_suspicious_directives,
    infer_scope,
    is_denied_path,
    is_entry_eligible,
    is_expired,
    load_redaction_config,
    load_retired_ids,
    scan_threat_content,
    scrub_text,
    stable_project_scope,
    validate_scope,
    validate_trust_tier,
)

EMBED_MODEL_ID = "minishlab/potion-retrieval-32M"
EMBED_DIM = 512
RRF_K = 20
VEC_MAX_L2 = 1.22
HALF_LIFE_DAYS = 45.0
MIN_DECAY = 0.35
HERMES_DB_PATH = Path(os.environ.get("HERMES_DB_PATH") or Path.home() / ".hermes" / "state.db")


def _hermes_db_exists() -> bool:
    try:
        return HERMES_DB_PATH.exists()
    except OSError:
        return False

_CURATED_SOURCES = ("agent_brain", "vault", "swarm_kanban", "hermes")
_SESSION_SOURCES = ("antigravity", "codex", "codex_bridge")
_VALID_SEARCH_MODES = ("facts", "sessions", "all")
_VAULT_EXCLUDED_DIRS = ("candidates", "candidate-skills")


def _atomic_write_text(path: Path, text: str) -> None:
    """Atomically write text to path via a sibling temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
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


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text cleanly to at most max_bytes UTF-8 bytes without splitting codepoints."""
    raw = (text or "").encode("utf-8")
    if len(raw) <= max_bytes:
        return text or ""
    return raw[:max_bytes].decode("utf-8", errors="ignore")
_CRON_TITLE_MARKERS = (
    "run nightly sleep-time memory consolidation",
    "run autonomous hands-free nightly memory consolidation",
    "nightly memory consolidation",
    "memory-consolidate",
)

_FTS_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does",
        "for", "from", "has", "have", "how", "i", "in", "is", "it", "me", "my",
        "of", "on", "or", "our", "should", "that", "the", "their", "this", "to",
        "was", "we", "were", "what", "when", "where", "which", "who", "why",
        "will", "with", "you", "your",
    }
)

_AB_META_RE = re.compile(r"^<!--\s*ab:meta\s+(\{.*?\})\s*-->\s*$", re.MULTILINE)
_FTS_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")


def _normalize_ws(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").replace("\u2018", "'").replace("\u2019", "'").replace("\u201c", '"').replace("\u201d", '"')).strip()


def _conversation_lineage(doc_id: str) -> str:
    if doc_id.startswith("agy:"):
        parts = doc_id.split(":")
        if len(parts) >= 2:
            return f"agy:{parts[1]}"
    return doc_id


def _is_cron_or_consolidation(title: str, body: str) -> bool:
    low_t = (title or "").lower()
    if any(m in low_t for m in _CRON_TITLE_MARKERS):
        return True
    low_b = (body or "")[:300].lower()
    return (
        "nightly sleep-time memory consolidation" in low_b
        or "nightly memory consolidation" in low_b
    )


def _is_search_echo(body: str) -> bool:
    low = (body or "")[:400].lower()
    return '"results": [' in low and '"score":' in low and "memory_search" in low


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _normalize_vec(vec: np.ndarray) -> bytes:
    arr = np.asarray(vec, dtype=np.float32).reshape(-1)
    norm = float(np.linalg.norm(arr))
    if norm > 0.0:
        arr = arr / norm
    return arr.tobytes()


def _filtered_query_terms(query: str) -> list[str]:
    tokens = _FTS_TOKEN_RE.findall(query or "")
    seen: set[str] = set()
    uniq_all: list[str] = []
    uniq_filtered: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low not in seen:
            seen.add(low)
            uniq_all.append(tok)
            if low not in _FTS_STOPWORDS:
                uniq_filtered.append(tok)
    return (uniq_filtered if uniq_filtered else uniq_all)[:16]


def _safe_fts_query(query: str, use_or: bool = False) -> str:
    terms = _filtered_query_terms(query)
    if not terms:
        return ""
    joiner = " OR " if use_or else " "
    return joiner.join(f'"{t}"' for t in terms)


def _parse_iso_age_days(iso_str: str | None) -> float:
    if not iso_str:
        return 0.0
    try:
        s = iso_str.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - dt
        return max(0.0, delta.total_seconds() / 86400.0)
    except Exception:
        return 0.0


def _is_expired(valid_to: str | None) -> bool:
    return is_expired(valid_to)


class MemoryStore:
    """Hybrid Markdown + SQLite FTS5 + sqlite-vec RRF memory store."""

    def __init__(
        self,
        root_dir: str | Path | None = None,
        cache_dir: str | Path | None = None,
        access_mode: str | None = None,
    ) -> None:
        self.root_dir = Path(
            root_dir
            or os.environ.get("ANTIGRAVITY_MEMORY_ROOT")
            or os.environ.get("AGENT_BRAIN_ROOT")
            or Path(__file__).resolve().parents[1]
        )
        self.vault_dir = self.root_dir / "vault"
        self.tombstones_path = self.vault_dir / "tombstones.jsonl"
        self.cache_dir = Path(
            cache_dir
            or os.environ.get("ANTIGRAVITY_MEMORY_CACHE_DIR")
            or os.environ.get("AGENT_BRAIN_CACHE_DIR")
            or Path.home() / ".cache" / "antigravity-memory"
        )
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.cache_dir / "index.db"
        self.access_mode = (
            access_mode
            or os.environ.get("ANTIGRAVITY_MEMORY_ACCESS_MODE")
            or os.environ.get("AGENT_BRAIN_ACCESS_MODE")
            or "full"
        ).strip()
        self.redaction_cfg = load_redaction_config(self.root_dir)

        self._vec_enabled: bool | None = None
        self._vec_error: str | None = None
        self._embedder: Any = None
        self._embed_error: str | None = None
        self._embed_lock = threading.Lock()
        self._db_lock = threading.Lock()
        self._last_vault_fp: tuple[tuple[str, int, int, int], ...] = ()

        self._ensure_schema()
        if not self.is_codex_ro:
            self.reconcile_supersessions()

    @property
    def is_codex_ro(self) -> bool:
        return self.access_mode in ("ro", "codex-ro")

    @contextlib.contextmanager
    def vault_lock(self) -> Iterator[None]:
        """Shared interprocess exclusive lock serializing all canonical vault Markdown mutations."""
        with exclusive_file_lock(self.cache_dir / "vault_write.lock"):
            yield

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA synchronous = NORMAL")
        if self._vec_enabled is not False:
            try:
                import sqlite_vec

                conn.enable_load_extension(True)
                sqlite_vec.load(conn)
                conn.enable_load_extension(False)
                self._vec_enabled = True
            except Exception as exc:
                self._vec_enabled = False
                self._vec_error = str(exc)
        return conn

    def _ensure_schema(self) -> None:
        with self._db_lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS documents (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        id TEXT UNIQUE NOT NULL,
                        path TEXT NOT NULL,
                        title TEXT NOT NULL,
                        source TEXT NOT NULL,
                        trust_tier TEXT NOT NULL,
                        scope TEXT NOT NULL,
                        valid_from TEXT NOT NULL,
                        valid_to TEXT,
                        ingested_at TEXT NOT NULL,
                        content_hash TEXT NOT NULL,
                        body TEXT NOT NULL,
                        evergreen INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE INDEX IF NOT EXISTS idx_documents_scope ON documents(scope);
                    CREATE INDEX IF NOT EXISTS idx_documents_source ON documents(source);
                    CREATE INDEX IF NOT EXISTS idx_documents_hash ON documents(content_hash);

                    CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
                        title,
                        body,
                        source,
                        scope,
                        content='documents',
                        content_rowid='seq',
                        tokenize='porter unicode61'
                    );

                    CREATE TABLE IF NOT EXISTS transcript_cursors (
                        conversation_id TEXT PRIMARY KEY,
                        transcript_path TEXT NOT NULL,
                        last_step_index INTEGER NOT NULL DEFAULT -1,
                        byte_offset INTEGER NOT NULL DEFAULT 0,
                        cwd TEXT NOT NULL DEFAULT '',
                        scope TEXT NOT NULL DEFAULT '',
                        updated_at TEXT NOT NULL
                    );
                    """
                )
                # Concurrency-safe auto-migration for existing DBs
                cols = {r["name"] for r in conn.execute("PRAGMA table_info(transcript_cursors)").fetchall()}
                for col_name, col_def in (
                    ("byte_offset", "INTEGER NOT NULL DEFAULT 0"),
                    ("cwd", "TEXT NOT NULL DEFAULT ''"),
                    ("scope", "TEXT NOT NULL DEFAULT ''"),
                ):
                    if col_name not in cols:
                        try:
                            conn.execute(f"ALTER TABLE transcript_cursors ADD COLUMN {col_name} {col_def}")
                        except sqlite3.OperationalError as exc:
                            if "duplicate column" not in str(exc).lower():
                                raise
                if self._vec_enabled:
                    conn.execute(
                        f"CREATE VIRTUAL TABLE IF NOT EXISTS documents_vec USING vec0(embedding float[{EMBED_DIM}])"
                    )
                conn.commit()
            finally:
                conn.close()

    def _get_embedder(self) -> Any:
        if self._embedder is not None:
            return self._embedder
        if self._embed_error is not None:
            return None
        with self._embed_lock:
            if self._embedder is not None:
                return self._embedder
            if self._embed_error is not None:
                return None
            try:
                hf_cache = self.cache_dir / "hf_cache"
                hf_cache.mkdir(parents=True, exist_ok=True)
                os.environ.setdefault("HF_HOME", str(hf_cache))
                os.environ.setdefault("HF_HUB_OFFLINE", "1")
                from model2vec import StaticModel

                self._embedder = StaticModel.from_pretrained(EMBED_MODEL_ID)
                return self._embedder
            except Exception as exc:
                self._embed_error = str(exc)
                return None

    def _embed_texts(self, texts: list[str]) -> list[bytes] | None:
        if not self._vec_enabled or not texts:
            return None
        embedder = self._get_embedder()
        if embedder is None:
            return None
        try:
            vecs = embedder.encode(texts)
            return [_normalize_vec(v) for v in vecs]
        except Exception as exc:
            self._embed_error = str(exc)
            return None

    @staticmethod
    def _strip_markdown_block(raw: str, doc_id: str) -> tuple[str, bool]:
        matches = list(_AB_META_RE.finditer(raw))
        for idx, m in enumerate(matches):
            try:
                meta = json.loads(m.group(1))
            except Exception:
                continue
            if meta.get("id") == doc_id:
                start = m.start()
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
                return raw[:start] + raw[end:], True
        return raw, False

    def _append_tombstone_entries(self, records: list[dict[str, Any]]) -> None:
        if not records:
            return
        self.tombstones_path.parent.mkdir(parents=True, exist_ok=True)
        with self.tombstones_path.open("a", encoding="utf-8") as f:
            for rec in records:
                f.write(json.dumps(rec) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def _scan_vault_entries(self) -> list[dict[str, Any]]:
        if not self.vault_dir.exists():
            return []
        entries: list[dict[str, Any]] = []
        for md_path in sorted(self.vault_dir.rglob("*.md")):
            if is_denied_path(str(md_path), self.redaction_cfg):
                continue
            try:
                rel_parts = md_path.relative_to(self.vault_dir).parts
            except Exception:
                rel_parts = ()
            if rel_parts and rel_parts[0] in _VAULT_EXCLUDED_DIRS:
                continue
            entries.extend(self.parse_markdown_file(md_path))
        return entries

    def load_tombstones(self) -> tuple[set[str], set[str], list[dict[str, Any]]]:
        ids: set[str] = set()
        hashes: set[str] = set()
        rows: list[dict[str, Any]] = []
        if not self.tombstones_path.exists():
            return ids, hashes, rows
        for line in self.tombstones_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if obj.get("id"):
                ids.add(str(obj["id"]))
            kind = str(obj.get("kind") or "").strip().lower()
            is_superseded = kind == "superseded" or (
                not kind and str(obj.get("reason") or "").startswith("Superseded by ")
            )
            if obj.get("content_hash") and not is_superseded:
                hashes.add(str(obj["content_hash"]))
            rows.append(obj)
        return ids, hashes, rows

    def _delete_doc_rows(self, conn: sqlite3.Connection, doc_id: str) -> None:
        row = conn.execute(
            "SELECT seq, title, body, source, scope FROM documents WHERE id = ?",
            (doc_id,),
        ).fetchone()
        if not row:
            return
        seq = row["seq"]
        conn.execute(
            "INSERT INTO documents_fts(documents_fts, rowid, title, body, source, scope) VALUES ('delete', ?, ?, ?, ?, ?)",
            (seq, row["title"], row["body"], row["source"], row["scope"]),
        )
        if self._vec_enabled:
            conn.execute("DELETE FROM documents_vec WHERE rowid = ?", (seq,))
        conn.execute("DELETE FROM documents WHERE seq = ?", (seq,))

    def _upsert_doc_in_conn(
        self,
        conn: sqlite3.Connection,
        *,
        doc_id: str,
        path: str,
        clean_title: str,
        clean_body: str,
        chash: str,
        source: str,
        trust_tier: str,
        scope: str,
        v_from: str,
        valid_to: str | None,
        ingested_at: str,
        evergreen: bool,
        vec_bytes: bytes | None,
    ) -> None:
        self._delete_doc_rows(conn, doc_id)
        cur = conn.execute(
            """
            INSERT INTO documents(id, path, title, source, trust_tier, scope, valid_from, valid_to, ingested_at, content_hash, body, evergreen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                doc_id,
                path,
                clean_title,
                source,
                trust_tier,
                scope,
                v_from,
                valid_to,
                ingested_at,
                chash,
                clean_body,
                1 if evergreen else 0,
            ),
        )
        seq = cur.lastrowid
        conn.execute(
            "INSERT INTO documents_fts(rowid, title, body, source, scope) VALUES (?, ?, ?, ?, ?)",
            (seq, clean_title, clean_body, source, scope),
        )
        if vec_bytes is not None and self._vec_enabled:
            conn.execute(
                "INSERT INTO documents_vec(rowid, embedding) VALUES (?, ?)",
                (seq, vec_bytes),
            )

    def _index_memory_tx(
        self,
        *,
        doc_id: str,
        path: str,
        clean_title: str,
        clean_body: str,
        chash: str,
        source: str,
        trust_tier: str,
        scope: str,
        v_from: str,
        valid_to: str | None,
        evergreen: bool,
        vec_bytes: bytes | None,
        supersedes_id: str | None = None,
    ) -> bool:
        """Atomically upsert the new memory and delete the superseded memory in one SQLite transaction."""
        ingested_at = _utc_now_iso()
        with self._db_lock:
            conn = self._connect()
            try:
                self._upsert_doc_in_conn(
                    conn,
                    doc_id=doc_id,
                    path=path,
                    clean_title=clean_title,
                    clean_body=clean_body,
                    chash=chash,
                    source=source,
                    trust_tier=trust_tier,
                    scope=scope,
                    v_from=v_from,
                    valid_to=valid_to,
                    ingested_at=ingested_at,
                    evergreen=evergreen,
                    vec_bytes=vec_bytes,
                )
                if supersedes_id:
                    self._delete_doc_rows(conn, supersedes_id)
                conn.commit()
                return True
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise
            finally:
                conn.close()

    def _vault_fingerprint(self) -> tuple[tuple[str, int, int, int], ...]:
        """Lightweight inode/mtime/size fingerprint detecting cross-process vault edits."""
        paths: list[Path] = [
            self.vault_dir / "USER.md",
            self.vault_dir / "MEMORY.md",
            self.tombstones_path,
        ]
        episodic_dir = self.vault_dir / "episodic"
        if episodic_dir.exists():
            paths.extend(sorted(episodic_dir.glob("*.md")))
        fp: list[tuple[str, int, int, int]] = []
        for p in paths:
            try:
                st = os.stat(p)
                rel = p.relative_to(self.vault_dir).as_posix()
                fp.append((rel, int(st.st_ino), int(st.st_mtime_ns), int(st.st_size)))
            except OSError:
                continue
        return tuple(fp)

    def _ensure_reconciled(self) -> None:
        """Reconcile interrupted supersessions whenever another process modified vault files."""
        if self.is_codex_ro or not self.vault_dir.exists():
            return
        fp = self._vault_fingerprint()
        if fp != self._last_vault_fp:
            self.reconcile_supersessions()

    def reconcile_supersessions(self) -> dict[str, int]:
        """Recover interrupted or chained supersessions from canonical Markdown before serving queries."""
        if self.is_codex_ro or not self.vault_dir.exists():
            return {"tombstones_added": 0, "markdown_stripped": 0, "db_pruned": 0, "db_indexed": 0}

        tomb_ids, tomb_hashes, _ = self.load_tombstones()
        entries = self._scan_vault_entries()
        inferred: dict[str, str] = {}
        for ent in entries:
            sup = ent.get("supersedes")
            if sup and str(sup).strip():
                inferred[str(sup).strip()] = ent["id"]
        all_retired = tomb_ids | set(inferred.keys())

        needs_tomb = any(tid not in tomb_ids for tid in inferred)
        needs_md = any(
            ent["id"] in all_retired and "archives/" not in str(ent.get("path") or "").replace("\\", "/")
            for ent in entries
        )
        needs_db = False
        active_superseding = [
            ent for ent in entries if ent.get("supersedes") and ent["id"] not in all_retired
        ]
        if all_retired or active_superseding:
            with self._db_lock:
                conn = self._connect()
                try:
                    existing_ids = {
                        r["id"] for r in conn.execute("SELECT id FROM documents").fetchall()
                    }
                finally:
                    conn.close()
            if any(rid in existing_ids for rid in all_retired):
                needs_db = True
            if any(ent["id"] not in existing_ids for ent in active_superseding):
                needs_db = True

        if not (needs_tomb or needs_md or needs_db):
            self._last_vault_fp = self._vault_fingerprint()
            return {"tombstones_added": 0, "markdown_stripped": 0, "db_pruned": 0, "db_indexed": 0}

        tombstones_added = 0
        markdown_stripped = 0
        db_pruned = 0
        db_indexed = 0

        with self.vault_lock():
            fresh_tomb_ids, fresh_tomb_hashes, _ = self.load_tombstones()
            fresh_entries = self._scan_vault_entries()
            inferred = {}
            for ent in fresh_entries:
                sup = ent.get("supersedes")
                if sup and str(sup).strip():
                    inferred[str(sup).strip()] = ent["id"]
            all_retired = fresh_tomb_ids | set(inferred.keys())

            now_iso = _utc_now_iso()
            new_tombs: list[dict[str, Any]] = []
            for tid in sorted(inferred):
                if tid in fresh_tomb_ids:
                    continue
                new_tombs.append(
                    {
                        "id": tid,
                        "kind": "superseded",
                        "content_hash": None,
                        "superseded_by": inferred[tid],
                        "revoked_at": now_iso,
                        "reason": f"Superseded by {inferred[tid]} (reconciled)",
                    }
                )
            if new_tombs:
                self._append_tombstone_entries(new_tombs)
                tombstones_added = len(new_tombs)

            by_path: dict[str, list[str]] = {}
            for ent in fresh_entries:
                rel_path = str(ent.get("path") or "")
                if ent["id"] in all_retired and rel_path and "archives/" not in rel_path.replace("\\", "/"):
                    by_path.setdefault(rel_path, []).append(ent["id"])
            for rel_path, ids_to_strip in by_path.items():
                md_path = self.root_dir / rel_path
                if not md_path.exists():
                    continue
                raw = md_path.read_text(encoding="utf-8", errors="replace")
                updated = raw
                changed = False
                for did in ids_to_strip:
                    updated, removed = self._strip_markdown_block(updated, did)
                    if removed:
                        markdown_stripped += 1
                        changed = True
                if changed:
                    _atomic_write_text(md_path, updated)

            with self._db_lock:
                conn = self._connect()
                try:
                    existing_ids = {
                        r["id"] for r in conn.execute("SELECT id FROM documents").fetchall()
                    }
                finally:
                    conn.close()

            to_index: list[dict[str, Any]] = []
            to_embed: list[str] = []
            for ent in fresh_entries:
                if not ent.get("supersedes") or ent["id"] in all_retired:
                    continue
                if ent["id"] in existing_ids:
                    continue
                clean_title = scrub_text(ent["title"]).strip() or ent["id"]
                clean_body = scrub_text(ent["body"]).strip()
                if not clean_body:
                    continue
                chash = _content_hash(f"{clean_title}\n{clean_body}")
                if chash in fresh_tomb_hashes:
                    continue
                ent_copy = dict(ent)
                ent_copy["clean_title"] = clean_title
                ent_copy["clean_body"] = clean_body
                ent_copy["chash"] = chash
                to_index.append(ent_copy)
                to_embed.append(f"{clean_title}\n{clean_body[:4000]}")

            vecs: list[bytes] | None = None
            if to_index and self._vec_enabled:
                vecs = self._embed_texts(to_embed)

            with self._db_lock:
                conn = self._connect()
                try:
                    for rid in all_retired:
                        if rid in existing_ids:
                            self._delete_doc_rows(conn, rid)
                            db_pruned += 1
                    for idx, ent in enumerate(to_index):
                        vec_b = vecs[idx] if (vecs is not None and idx < len(vecs) and self._vec_enabled) else None
                        self._upsert_doc_in_conn(
                            conn,
                            doc_id=ent["id"],
                            path=ent["path"],
                            clean_title=ent["clean_title"],
                            clean_body=ent["clean_body"],
                            chash=ent["chash"],
                            source=ent["source"],
                            trust_tier=ent["trust_tier"],
                            scope=ent["scope"],
                            v_from=ent.get("valid_from") or now_iso,
                            valid_to=ent.get("valid_to"),
                            ingested_at=now_iso,
                            evergreen=bool(ent.get("evergreen")),
                            vec_bytes=vec_b,
                        )
                        db_indexed += 1
                    conn.commit()
                finally:
                    conn.close()

        self._last_vault_fp = self._vault_fingerprint()
        return {
            "tombstones_added": tombstones_added,
            "markdown_stripped": markdown_stripped,
            "db_pruned": db_pruned,
            "db_indexed": db_indexed,
        }

    def upsert_document(
        self,
        doc_id: str,
        path: str,
        title: str,
        body: str,
        source: str = "antigravity",
        trust_tier: str = "agent_local",
        scope: str = "global",
        valid_from: str | None = None,
        valid_to: str | None = None,
        evergreen: bool = False,
        compute_vec: bool = True,
    ) -> bool:
        """Scrub, tombstone-check, and upsert a document into SQLite."""
        validate_trust_tier(trust_tier)
        validate_scope(scope)
        clean_title = scrub_text(title).strip() or doc_id
        clean_body = scrub_text(body).strip()
        if not clean_body:
            return False
        chash = _content_hash(f"{clean_title}\n{clean_body}")

        tomb_ids, tomb_hashes, _ = self.load_tombstones()
        if doc_id in tomb_ids or chash in tomb_hashes:
            with self._db_lock:
                conn = self._connect()
                try:
                    self._delete_doc_rows(conn, doc_id)
                    conn.commit()
                finally:
                    conn.close()
            return False

        v_from = valid_from or _utc_now_iso()
        ingested_at = _utc_now_iso()
        vec_bytes: bytes | None = None
        if compute_vec and self._vec_enabled:
            vecs = self._embed_texts([f"{clean_title}\n{clean_body[:4000]}"])
            if vecs:
                vec_bytes = vecs[0]

        with self._db_lock:
            conn = self._connect()
            try:
                existing = conn.execute(
                    "SELECT seq, path, content_hash, source, trust_tier, scope, valid_from, valid_to, evergreen FROM documents WHERE id = ?",
                    (doc_id,),
                ).fetchone()
                has_vec = False
                if existing and self._vec_enabled:
                    vrow = conn.execute(
                        "SELECT rowid FROM documents_vec WHERE rowid = ?",
                        (existing["seq"],),
                    ).fetchone()
                    has_vec = vrow is not None
                if (
                    existing
                    and existing["content_hash"] == chash
                    and existing["path"] == path
                    and existing["source"] == source
                    and existing["trust_tier"] == trust_tier
                    and existing["scope"] == scope
                    and existing["valid_from"] == v_from
                    and existing["valid_to"] == valid_to
                    and int(existing["evergreen"]) == (1 if evergreen else 0)
                    and (not (compute_vec and self._vec_enabled) or has_vec or vec_bytes is None)
                ):
                    return True
                self._upsert_doc_in_conn(
                    conn,
                    doc_id=doc_id,
                    path=path,
                    clean_title=clean_title,
                    clean_body=clean_body,
                    chash=chash,
                    source=source,
                    trust_tier=trust_tier,
                    scope=scope,
                    v_from=v_from,
                    valid_to=valid_to,
                    ingested_at=ingested_at,
                    evergreen=evergreen,
                    vec_bytes=vec_bytes,
                )
                conn.commit()
                return True
            finally:
                conn.close()

    def parse_markdown_file(self, md_path: Path) -> list[dict[str, Any]]:
        """Parse a canonical or archival Markdown file into structured chunks."""
        text = md_path.read_text(encoding="utf-8", errors="replace")
        rel_path = md_path.relative_to(self.root_dir).as_posix() if md_path.is_relative_to(self.root_dir) else str(md_path).replace("\\", "/")
        default_evergreen = md_path.name in ("MEMORY.md", "USER.md") and "archives" not in rel_path
        default_source = "hermes" if "/hermes/" in rel_path else ("codex" if "/codex/" in rel_path else "vault")

        matches = list(_AB_META_RE.finditer(text))
        entries: list[dict[str, Any]] = []
        if matches:
            for idx, m in enumerate(matches):
                start = m.end()
                end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
                chunk = text[start:end].strip()
                if not chunk:
                    continue
                try:
                    meta = json.loads(m.group(1))
                except Exception:
                    meta = {}
                lines = chunk.splitlines()
                title = meta.get("title") or lines[0].lstrip("# ").strip() or rel_path
                entries.append(
                    {
                        "id": str(meta.get("id") or f"{rel_path}#{idx}"),
                        "path": rel_path,
                        "title": title,
                        "body": chunk,
                        "source": str(meta.get("source") or default_source),
                        "trust_tier": str(meta.get("trust_tier") or "agent_local"),
                        "scope": str(meta.get("scope") or infer_scope(chunk, rel_path, self.redaction_cfg)),
                        "valid_from": meta.get("valid_from"),
                        "valid_to": meta.get("valid_to"),
                        "evergreen": bool(meta.get("evergreen", default_evergreen)),
                        "supersedes": (str(meta.get("supersedes")).strip() or None) if meta.get("supersedes") else None,
                    }
                )
            return entries

        # Skip header-only stub files (e.g., episodic file whose entries were revoked)
        non_header_lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("# ")]
        if not non_header_lines:
            return []

        # Fallback: split by H2 headings for human-edited Markdown
        sections = re.split(r"(?m)^##\s+", text)
        if len(sections) <= 1:
            body = text.strip()
            if not body:
                return []
            first_line = body.splitlines()[0].lstrip("# ").strip()
            return [
                {
                    "id": f"md:{rel_path}#0",
                    "path": rel_path,
                    "title": first_line or md_path.stem,
                    "body": body,
                    "source": default_source,
                    "trust_tier": "user_verified" if default_evergreen else "agent_local",
                    "scope": infer_scope(body, rel_path, self.redaction_cfg),
                    "valid_from": None,
                    "valid_to": None,
                    "evergreen": default_evergreen,
                    "supersedes": None,
                }
            ]

        for idx, sec in enumerate(sections):
            sec = sec.strip()
            if not sec:
                continue
            lines = sec.splitlines()
            title = lines[0].lstrip("# ").strip()
            body = f"## {sec}" if idx > 0 else sec
            entries.append(
                {
                    "id": f"md:{rel_path}#{idx}",
                    "path": rel_path,
                    "title": title or md_path.stem,
                    "body": body,
                    "source": default_source,
                    "trust_tier": "user_verified" if default_evergreen else "agent_local",
                    "scope": infer_scope(body, rel_path, self.redaction_cfg),
                    "valid_from": None,
                    "valid_to": None,
                    "evergreen": default_evergreen,
                    "supersedes": None,
                }
            )
        return entries

    def sync_vault(self, full_rebuild: bool = False) -> dict[str, int]:
        """Index all Markdown files in vault/ while enforcing tombstones.jsonl.

        Preserves antigravity transcript rows and transcript_cursors even when full_rebuild=True,
        excludes unreviewed candidate staging folders, detects metadata/path/missing-vector changes,
        rechecks tombstones at commit time under vault_lock, and prunes orphans only on complete scans.
        """
        if not self.vault_dir.exists():
            return {
                "total_vault_entries": 0,
                "indexed_or_updated": 0,
                "pruned_orphans": 0,
                "skipped_tombstoned": 0,
                "degraded_missing_vault": 1,
            }

        if not self.is_codex_ro:
            self.reconcile_supersessions()
        tomb_ids, tomb_hashes, _ = self.load_tombstones()
        entries = self._scan_vault_entries()

        # Batch-embed new/changed entries once for speed
        texts_to_embed: list[str] = []
        filtered: list[dict[str, Any]] = []
        skipped_tomb = 0
        seen_vault_ids: set[str] = set()

        with self._db_lock:
            conn = self._connect()
            try:
                vec_rowids: set[int] = set()
                if self._vec_enabled:
                    try:
                        vec_rowids = {
                            int(r["rowid"])
                            for r in conn.execute("SELECT rowid FROM documents_vec").fetchall()
                        }
                    except sqlite3.OperationalError:
                        vec_rowids = set()
                existing_meta = {
                    row["id"]: (
                        row["content_hash"],
                        row["path"],
                        row["source"],
                        row["trust_tier"],
                        row["scope"],
                        row["valid_from"],
                        row["valid_to"],
                        int(row["evergreen"]),
                        int(row["seq"]) in vec_rowids,
                    )
                    for row in conn.execute(
                        "SELECT seq, id, path, content_hash, source, trust_tier, scope, valid_from, valid_to, evergreen FROM documents"
                    ).fetchall()
                }
                existing_vault_backed = {
                    row["id"]
                    for row in conn.execute(
                        "SELECT id FROM documents WHERE source NOT IN ('antigravity', 'codex_bridge')"
                    ).fetchall()
                }
            finally:
                conn.close()

        for ent in entries:
            clean_title = scrub_text(ent["title"]).strip() or ent["id"]
            clean_body = scrub_text(ent["body"]).strip()
            if not clean_body:
                continue
            chash = _content_hash(f"{clean_title}\n{clean_body}")
            if ent["id"] in tomb_ids or chash in tomb_hashes:
                skipped_tomb += 1
                continue
            seen_vault_ids.add(ent["id"])
            ent["clean_title"] = clean_title
            ent["clean_body"] = clean_body
            ent["chash"] = chash
            prev = existing_meta.get(ent["id"])
            expected_vfrom = ent.get("valid_from") or (prev[5] if prev else None)
            sig = (
                chash,
                ent["path"],
                ent["source"],
                ent["trust_tier"],
                ent["scope"],
                expected_vfrom,
                ent.get("valid_to"),
                1 if ent.get("evergreen") else 0,
                True if self._vec_enabled else (prev[8] if prev else False),
            )
            if not full_rebuild and prev == sig:
                continue
            filtered.append(ent)
            texts_to_embed.append(f"{clean_title}\n{clean_body[:4000]}")

        vecs: list[bytes] | None = None
        if filtered and self._vec_enabled:
            vecs = self._embed_texts(texts_to_embed)

        orphans = existing_vault_backed - seen_vault_ids
        indexed = 0
        pruned = 0
        # Serialize commit phase with vault_lock and re-read tombstones so concurrent revokes cannot be resurrected
        with self.vault_lock():
            fresh_tomb_ids, fresh_tomb_hashes, _ = self.load_tombstones()
            with self._db_lock:
                conn = self._connect()
                try:
                    for tid in fresh_tomb_ids:
                        self._delete_doc_rows(conn, tid)
                    if fresh_tomb_hashes:
                        placeholders = ",".join("?" for _ in fresh_tomb_hashes)
                        rows = conn.execute(
                            f"SELECT id FROM documents WHERE content_hash IN ({placeholders})",
                            tuple(fresh_tomb_hashes),
                        ).fetchall()
                        for r in rows:
                            self._delete_doc_rows(conn, r["id"])
                    for oid in orphans:
                        self._delete_doc_rows(conn, oid)
                        pruned += 1

                    now_iso = _utc_now_iso()
                    for idx, ent in enumerate(filtered):
                        if ent["id"] in fresh_tomb_ids or ent["chash"] in fresh_tomb_hashes:
                            skipped_tomb += 1
                            continue
                        self._delete_doc_rows(conn, ent["id"])
                        cur = conn.execute(
                            """
                            INSERT INTO documents(id, path, title, source, trust_tier, scope, valid_from, valid_to, ingested_at, content_hash, body, evergreen)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                ent["id"],
                                ent["path"],
                                ent["clean_title"],
                                ent["source"],
                                ent["trust_tier"],
                                ent["scope"],
                                ent.get("valid_from") or now_iso,
                                ent.get("valid_to"),
                                now_iso,
                                ent["chash"],
                                ent["clean_body"],
                                1 if ent.get("evergreen") else 0,
                            ),
                        )
                        seq = cur.lastrowid
                        conn.execute(
                            "INSERT INTO documents_fts(rowid, title, body, source, scope) VALUES (?, ?, ?, ?, ?)",
                            (seq, ent["clean_title"], ent["clean_body"], ent["source"], ent["scope"]),
                        )
                        if vecs is not None and idx < len(vecs) and self._vec_enabled:
                            conn.execute(
                                "INSERT INTO documents_vec(rowid, embedding) VALUES (?, ?)",
                                (seq, vecs[idx]),
                            )
                        indexed += 1
                    conn.commit()
                finally:
                    conn.close()

        self._last_vault_fp = self._vault_fingerprint()
        return {
            "total_vault_entries": len(entries),
            "indexed_or_updated": indexed,
            "pruned_orphans": pruned,
            "skipped_tombstoned": skipped_tomb,
            "embedding_degraded": int(bool(filtered and self._vec_enabled and vecs is None)),
        }

    def add_memory(
        self,
        title: str,
        content: str,
        scope: str = "global",
        trust_tier: str = "agent_local",
        evergreen: bool = False,
        valid_to: str | None = None,
        supersedes: str | None = None,
    ) -> dict[str, Any]:
        if self.is_codex_ro:
            raise PermissionError("memory_add is disabled in codex-ro mode")
        validate_trust_tier(trust_tier)
        validate_scope(scope)

        if evergreen and trust_tier == "untrusted_external":
            raise ValueError("Refusing to promote untrusted_external memory to evergreen MEMORY.md")
        threats = scan_threat_content(f"{title}\n{content}")
        if threats:
            raise ValueError(f"Rejected memory write containing threat directives: {', '.join(threats)}")

        clean_title = scrub_text(title).strip()
        clean_content = scrub_text(content).strip()
        if not clean_title or not clean_content:
            raise ValueError("Both title and content must be non-empty after redaction")

        supersedes_id = (supersedes or "").strip() or None
        now_iso = _utc_now_iso()
        date_str = now_iso[:10]
        doc_id = f"mem:{date_str}:{uuid.uuid4().hex[:8]}"
        body_text = f"## {clean_title}\n\n{clean_content}"
        chash = _content_hash(f"{clean_title}\n{body_text}")
        meta: dict[str, Any] = {
            "id": doc_id,
            "title": clean_title,
            "source": "agent_brain",
            "trust_tier": trust_tier,
            "scope": scope,
            "valid_from": now_iso,
            "last_verified": now_iso,
            "valid_to": valid_to,
            "evergreen": bool(evergreen),
        }
        if supersedes_id:
            meta["supersedes"] = supersedes_id

        if evergreen:
            target = self.vault_dir / "MEMORY.md"
        else:
            episodic_dir = self.vault_dir / "episodic"
            episodic_dir.mkdir(parents=True, exist_ok=True)
            target = episodic_dir / f"{date_str}.md"

        block = f"\n<!-- ab:meta {json.dumps(meta, separators=(',', ':'))} -->\n{body_text}\n"
        rel_path = target.relative_to(self.root_dir).as_posix()

        vec_bytes: bytes | None = None
        if self._vec_enabled:
            vecs = self._embed_texts([f"{clean_title}\n{body_text[:4000]}"])
            if vecs:
                vec_bytes = vecs[0]

        with self.vault_lock():
            tomb_ids, tomb_hashes, _ = self.load_tombstones()
            if doc_id in tomb_ids or chash in tomb_hashes:
                if supersedes_id:
                    raise ValueError(
                        f"Cannot supersede {supersedes_id}: replacement content matches a permanently revoked tombstone"
                    )
                return {
                    "id": doc_id,
                    "path": rel_path,
                    "indexed": False,
                    "scope": scope,
                    "trust_tier": trust_tier,
                    "last_verified": now_iso,
                    "similar_existing": [],
                }

            old_rel_path: str | None = None
            old_md_path: Path | None = None
            if supersedes_id:
                with self._db_lock:
                    conn = self._connect()
                    try:
                        target_row = conn.execute(
                            "SELECT id, path, source FROM documents WHERE id = ?",
                            (supersedes_id,),
                        ).fetchone()
                    finally:
                        conn.close()
                if not target_row or supersedes_id in tomb_ids:
                    raise ValueError(f"Cannot supersede missing or retired document: {supersedes_id}")
                if "archives/" in str(target_row["path"]).replace("\\", "/") or target_row["source"] == "antigravity":
                    raise ValueError(f"Cannot supersede immutable/archive document: {supersedes_id}")
                old_rel_path = str(target_row["path"])
                old_md_path = self.root_dir / old_rel_path
                if old_md_path.exists() and "archives/" not in old_rel_path.replace("\\", "/"):
                    for old_ent in self.parse_markdown_file(old_md_path):
                        if old_ent["id"] == supersedes_id and old_ent.get("supersedes"):
                            prev_sup = str(old_ent["supersedes"]).strip()
                            if prev_sup and prev_sup not in tomb_ids:
                                self._append_tombstone_entries(
                                    [
                                        {
                                            "id": prev_sup,
                                            "kind": "superseded",
                                            "content_hash": None,
                                            "superseded_by": supersedes_id,
                                            "revoked_at": now_iso,
                                            "reason": f"Superseded by {supersedes_id} (chained)",
                                        }
                                    ]
                                )
                                tomb_ids.add(prev_sup)
                            break

            target_existed = target.exists()
            orig_target_text = target.read_text(encoding="utf-8", errors="replace") if target_existed else ""
            base_text = orig_target_text
            if not base_text:
                base_text = "# Evergreen Memory\n" if evergreen else f"# Episodic Log ({date_str})\n"
            if supersedes_id and old_md_path is not None and old_md_path == target:
                stripped_text, _ = self._strip_markdown_block(base_text, supersedes_id)
                new_target_text = stripped_text + block
            else:
                new_target_text = base_text + block

            _atomic_write_text(target, new_target_text)
            try:
                ok = self._index_memory_tx(
                    doc_id=doc_id,
                    path=rel_path,
                    clean_title=clean_title,
                    clean_body=body_text,
                    chash=chash,
                    source="agent_brain",
                    trust_tier=trust_tier,
                    scope=scope,
                    v_from=now_iso,
                    valid_to=valid_to,
                    evergreen=evergreen,
                    vec_bytes=vec_bytes,
                    supersedes_id=supersedes_id,
                )
            except Exception:
                if target_existed:
                    _atomic_write_text(target, orig_target_text)
                else:
                    target.unlink(missing_ok=True)
                raise

            if not ok:
                if target_existed:
                    _atomic_write_text(target, orig_target_text)
                else:
                    target.unlink(missing_ok=True)
                if supersedes_id:
                    raise RuntimeError(f"Indexing failed for {doc_id}; preserved {supersedes_id}")
                return {
                    "id": doc_id,
                    "path": rel_path,
                    "indexed": False,
                    "scope": scope,
                    "trust_tier": trust_tier,
                    "last_verified": now_iso,
                    "similar_existing": [],
                }

            if supersedes_id:
                self._append_tombstone_entries(
                    [
                        {
                            "id": supersedes_id,
                            "kind": "superseded",
                            "content_hash": None,
                            "superseded_by": doc_id,
                            "revoked_at": now_iso,
                            "reason": f"Superseded by {doc_id}",
                        }
                    ]
                )
                if old_md_path is not None and old_md_path != target and old_md_path.exists() and "archives/" not in (old_rel_path or "").replace("\\", "/"):
                    old_raw = old_md_path.read_text(encoding="utf-8", errors="replace")
                    old_updated, removed = self._strip_markdown_block(old_raw, supersedes_id)
                    if removed:
                        _atomic_write_text(old_md_path, old_updated)

        similar_existing: list[dict[str, Any]] = []
        if evergreen and not supersedes_id:
            dup_query = f"{clean_title} {clean_content[:200]}"
            diag: dict[str, Any] = {}
            sim_hits = self._run_hybrid_query(
                query=dup_query,
                limit=4,
                scope=scope,
                allowed_sources=_CURATED_SOURCES,
                include_expired=False,
                _diag=diag,
            )
            vec_active = bool(diag.get("vec_active"))
            threshold = 0.16 if vec_active else 0.095
            q_terms = [t.lower() for t in _filtered_query_terms(dup_query)]
            min_overlap = 2 if len(q_terms) >= 3 else 1
            for h in sim_hits:
                if h["id"] == doc_id or not h.get("evergreen"):
                    continue
                if float(h.get("score", 0.0)) < threshold:
                    continue
                if not vec_active:
                    cand_tokens = {
                        t.lower()
                        for t in _FTS_TOKEN_RE.findall(f"{h.get('title', '')} {h.get('snippet', '')}")
                    }
                    overlap = sum(1 for qt in q_terms if qt in cand_tokens)
                    if overlap < min_overlap:
                        continue
                similar_existing.append({"id": h["id"], "title": h["title"], "score": h["score"]})
                if len(similar_existing) >= 3:
                    break

        self._last_vault_fp = self._vault_fingerprint()
        out: dict[str, Any] = {
            "id": doc_id,
            "path": rel_path,
            "indexed": ok,
            "scope": scope,
            "trust_tier": trust_tier,
            "last_verified": now_iso,
            "similar_existing": similar_existing,
        }
        if supersedes_id:
            out["superseded"] = supersedes_id
        return out

    def patch_memory(
        self,
        doc_id: str,
        old_text: str,
        new_text: str,
        scope: str | None = None,
        valid_to: str | None = None,
        trust_tier: str | None = None,
        verified: bool = False,
    ) -> dict[str, Any]:
        """Surgically patch an existing vault memory block under vault_lock with atomic write."""
        if self.is_codex_ro:
            raise PermissionError("memory_patch is disabled in codex-ro mode")
        threats = scan_threat_content(new_text)
        if threats:
            raise ValueError(f"Rejected memory patch containing threat directives: {', '.join(threats)}")
        if scope is not None:
            validate_scope(scope)
        if trust_tier is not None:
            validate_trust_tier(trust_tier)

        with self.vault_lock():
            with self._db_lock:
                conn = self._connect()
                try:
                    row = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
                finally:
                    conn.close()
            if not row:
                raise ValueError(f"Document not found: {doc_id}")
            rel_path = str(row["path"])
            if "archives/" in rel_path.replace("\\", "/") or row["source"] == "antigravity":
                raise ValueError(f"Cannot patch immutable/archive document: {doc_id}")
            md_path = self.root_dir / rel_path
            if not md_path.exists():
                raise ValueError(f"Canonical file missing for {doc_id}: {rel_path}")

            raw = md_path.read_text(encoding="utf-8")
            matches = list(_AB_META_RE.finditer(raw))
            for idx, m in enumerate(matches):
                try:
                    meta = json.loads(m.group(1))
                except Exception:
                    continue
                if meta.get("id") != doc_id:
                    continue
                body_start = m.end()
                body_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
                chunk = raw[body_start:body_end]
                clean_new = scrub_text(new_text)
                if old_text and old_text in chunk:
                    patched_chunk = chunk.replace(old_text, clean_new, 1)
                elif old_text:
                    tokens = old_text.strip().split()
                    if not tokens:
                        raise ValueError("old_text cannot be whitespace-only")
                    pattern = r"\s+".join(re.escape(tok) for tok in tokens)
                    patched_chunk, nsub = re.subn(pattern, lambda _: clean_new, chunk, count=1)
                    if nsub == 0:
                        raise ValueError(f"old_text not found in {doc_id}; fetch current content via memory_get first")
                else:
                    patched_chunk = chunk.rstrip() + "\n" + clean_new + "\n"

                if not patched_chunk.strip():
                    raise ValueError("Patch would leave an empty memory entry; use memory_revoke instead")

                if scope is not None:
                    meta["scope"] = scope
                if valid_to is not None:
                    meta["valid_to"] = valid_to
                if trust_tier is not None:
                    if meta.get("evergreen") and trust_tier == "untrusted_external":
                        raise ValueError("Cannot set evergreen memory to untrusted_external")
                    meta["trust_tier"] = trust_tier
                meta["updated_at"] = _utc_now_iso()
                if verified:
                    meta["last_verified"] = meta["updated_at"]

                new_meta_line = f"<!-- ab:meta {json.dumps(meta, separators=(',', ':'))} -->"
                updated_raw = raw[: m.start()] + new_meta_line + patched_chunk + raw[body_end:]
                _atomic_write_text(md_path, updated_raw)

                ok = self.upsert_document(
                    doc_id=doc_id,
                    path=rel_path,
                    title=str(meta.get("title") or row["title"]),
                    body=patched_chunk.strip(),
                    source=str(meta.get("source") or row["source"]),
                    trust_tier=str(meta.get("trust_tier") or row["trust_tier"]),
                    scope=str(meta.get("scope") or row["scope"]),
                    valid_from=meta.get("valid_from") or row["valid_from"],
                    valid_to=meta.get("valid_to"),
                    evergreen=bool(meta.get("evergreen", row["evergreen"])),
                )
                self._last_vault_fp = self._vault_fingerprint()
                return {
                    "patched": True,
                    "id": doc_id,
                    "path": rel_path,
                    "indexed": ok,
                    "scope": meta.get("scope"),
                    "trust_tier": meta.get("trust_tier"),
                    "updated_at": meta["updated_at"],
                    "last_verified": meta.get("last_verified") or meta.get("valid_from"),
                }
            raise ValueError(f"Metadata block for {doc_id} not found in {rel_path}")

    def propose_memory(
        self,
        title: str,
        claim: str,
        evidence: str,
        kind: str = "semantic",
        scope: str = "global",
        trust_tier: str = "agent_local",
        valid_to: str | None = None,
    ) -> dict[str, Any]:
        """Stage a lightweight evidence-backed memory candidate for autonomous nightly consolidation."""
        if self.is_codex_ro:
            raise PermissionError("memory_propose is disabled in codex-ro mode")
        validate_scope(scope)
        validate_trust_tier(trust_tier)
        if kind not in ("standing", "semantic", "episodic"):
            raise ValueError("kind must be 'standing', 'semantic', or 'episodic'")
        threats = scan_threat_content(f"{title}\n{claim}\n{evidence}")
        if threats:
            raise ValueError(f"Rejected candidate containing threat directives: {', '.join(threats)}")

        clean_title = scrub_text(title).strip()
        clean_claim = scrub_text(claim).strip()
        clean_evidence = scrub_text(evidence).strip()
        if not clean_title or not clean_claim or not clean_evidence:
            raise ValueError("title, claim, and evidence must all be non-empty")

        cand_dir = self.vault_dir / "candidates"
        cand_file = cand_dir / "memory_candidates.jsonl"
        now_iso = _utc_now_iso()
        cid = f"cand:{now_iso[:10]}:{uuid.uuid4().hex[:8]}"
        record = {
            "id": cid,
            "status": "pending",
            "created_at": now_iso,
            "kind": kind,
            "title": clean_title,
            "claim": clean_claim,
            "evidence": clean_evidence,
            "scope": scope,
            "trust_tier": trust_tier,
            "valid_to": valid_to,
        }
        with self.vault_lock():
            cand_dir.mkdir(parents=True, exist_ok=True)
            with cand_file.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                f.flush()
                os.fsync(f.fileno())
        return {"staged": True, "candidate_id": cid, "path": cand_file.relative_to(self.root_dir).as_posix()}

    def list_candidates(self, status: str = "pending", limit: int = 30) -> dict[str, Any]:
        """List staged memory candidates filtered by status (pending, promoted, discarded, all)."""
        cand_file = self.vault_dir / "candidates" / "memory_candidates.jsonl"
        if not cand_file.exists():
            return {"count": 0, "candidates": []}
        out: list[dict[str, Any]] = []
        for line in cand_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if self.is_codex_ro and rec.get("scope") == "private_ops":
                continue
            if status != "all" and rec.get("status") != status:
                continue
            out.append(rec)
            if len(out) >= max(1, min(limit, 100)):
                break
        return {"count": len(out), "candidates": out}

    def resolve_candidate(
        self,
        candidate_id: str,
        status: str,
        result_doc_id: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        """Transition a staged memory candidate to promoted/discarded/superseded atomically."""
        if self.is_codex_ro:
            raise PermissionError("memory_resolve_candidate is disabled in codex-ro mode")
        if status not in ("promoted", "discarded", "superseded"):
            raise ValueError("status must be 'promoted', 'discarded', or 'superseded'")
        cand_file = self.vault_dir / "candidates" / "memory_candidates.jsonl"
        with self.vault_lock():
            if not cand_file.exists():
                raise ValueError(f"Candidate not found: {candidate_id}")
            lines = cand_file.read_text(encoding="utf-8", errors="replace").splitlines()
            updated_lines: list[str] = []
            found = False
            for line in lines:
                s = line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except Exception:
                    updated_lines.append(s)
                    continue
                if rec.get("id") == candidate_id:
                    rec["status"] = status
                    rec["resolved_at"] = _utc_now_iso()
                    if result_doc_id:
                        rec["result_doc_id"] = result_doc_id
                    if note:
                        rec["resolution_note"] = scrub_text(note).strip()
                    found = True
                updated_lines.append(json.dumps(rec, ensure_ascii=False))
            if not found:
                raise ValueError(f"Candidate not found: {candidate_id}")
            _atomic_write_text(cand_file, "\n".join(updated_lines) + "\n")
        return {"resolved": True, "candidate_id": candidate_id, "status": status, "result_doc_id": result_doc_id}

    def recent_documents(
        self,
        since_seq: int = 0,
        source: str | None = None,
        scope: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Deterministically enumerate newly indexed documents by monotonic seq watermark."""
        if scope:
            validate_scope(scope)
        if self.is_codex_ro and scope == "private_ops":
            return {"count": 0, "since_seq": int(since_seq), "next_seq": int(since_seq), "head_seq": int(since_seq), "results": []}

        self._ensure_reconciled()
        retired_ids = load_retired_ids(self.vault_dir)

        clauses = ["seq > ?"]
        params: list[Any] = [int(since_seq)]
        if self.is_codex_ro:
            clauses.append("scope != 'private_ops'")
        if scope:
            clauses.append("scope = ?")
            params.append(scope)
        if source:
            clauses.append("source = ?")
            params.append(source)

        lim = max(1, min(limit, 50))
        filter_in_python = False
        if retired_ids:
            if len(retired_ids) <= 500:
                ph = ",".join("?" for _ in retired_ids)
                clauses.append(f"id NOT IN ({ph})")
                params.extend(sorted(retired_ids))
            else:
                filter_in_python = True
        where_sql = " AND ".join(clauses)
        fetch_lim = min(lim + len(retired_ids), 2000) if filter_in_python else lim
        params.append(fetch_lim)
        with self._db_lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"""
                    SELECT seq, id, title, source, trust_tier, scope, valid_from, valid_to, evergreen, substr(body, 1, 320) AS snippet
                    FROM documents
                    WHERE {where_sql}
                    ORDER BY seq ASC
                    LIMIT ?
                    """,
                    tuple(params),
                ).fetchall()
                head_row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM documents").fetchone()
            finally:
                conn.close()

        items: list[dict[str, Any]] = []
        last_seq = int(since_seq)
        for r in rows:
            last_seq = int(r["seq"])
            if filter_in_python and r["id"] in retired_ids:
                continue
            items.append(
                {
                    "seq": int(r["seq"]),
                    "id": r["id"],
                    "title": r["title"],
                    "source": r["source"],
                    "trust_tier": r["trust_tier"],
                    "scope": r["scope"],
                    "date": (r["valid_from"] or "")[:10],
                    "evergreen": bool(r["evergreen"]),
                    "snippet": (r["snippet"] or "").strip(),
                }
            )
            if len(items) >= lim:
                break
        if not filter_in_python:
            last_seq = items[-1]["seq"] if items else int(since_seq)
        return {
            "count": len(items),
            "since_seq": int(since_seq),
            "next_seq": last_seq,
            "head_seq": int(head_row["m"] or 0),
            "results": items,
        }

    def revoke_memory(self, doc_id: str, reason: str = "") -> dict[str, Any]:
        if self.is_codex_ro:
            raise PermissionError("memory_revoke is disabled in codex-ro mode")

        with self.vault_lock():
            with self._db_lock:
                conn = self._connect()
                try:
                    row = conn.execute(
                        "SELECT id, content_hash, path FROM documents WHERE id = ?",
                        (doc_id,),
                    ).fetchone()
                    chash = row["content_hash"] if row else None
                    path_rel = row["path"] if row else None
                finally:
                    conn.close()

            # Persist durable tombstone intent FIRST before mutating Markdown or derived SQLite rows
            tomb = {
                "id": doc_id,
                "kind": "revoked",
                "content_hash": chash,
                "revoked_at": _utc_now_iso(),
                "reason": scrub_text(reason or "user_revoked"),
            }
            self._append_tombstone_entries([tomb])

            # Atomically strip block in canonical Markdown if local file exists
            if path_rel:
                md_path = self.root_dir / path_rel
                if md_path.exists() and "archives/" not in path_rel.replace("\\", "/"):
                    raw = md_path.read_text(encoding="utf-8")
                    updated, removed = self._strip_markdown_block(raw, doc_id)
                    if removed:
                        _atomic_write_text(md_path, updated)

            with self._db_lock:
                conn = self._connect()
                try:
                    self._delete_doc_rows(conn, doc_id)
                    conn.commit()
                finally:
                    conn.close()

        self._last_vault_fp = self._vault_fingerprint()
        return {"revoked": True, "id": doc_id, "content_hash": chash}

    def search_hermes_sessions(
        self,
        query: str,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        """Read-only FTS5 search against ~/.hermes/state.db without locking Hermes."""
        if not _hermes_db_exists():
            return []
        fts_q_and = _safe_fts_query(query, use_or=False)
        fts_q_or = _safe_fts_query(query, use_or=True)
        if not fts_q_and:
            return []

        results: list[dict[str, Any]] = []
        try:
            conn = sqlite3.connect(f"file:{HERMES_DB_PATH}?mode=ro", uri=True, timeout=2.0)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 2000")
            try:
                sql = """
                    SELECT
                        s.id AS session_id,
                        s.title AS title,
                        s.cwd AS cwd,
                        datetime(s.started_at, 'unixepoch') AS started_at,
                        m.role AS role,
                        substr(COALESCE(m.content, ''), 1, 800) AS snippet,
                        bm25(messages_fts) AS rank_score
                    FROM messages_fts f
                    JOIN messages m ON m.id = f.rowid
                    JOIN sessions s ON s.id = m.session_id
                    WHERE messages_fts MATCH ?
                      AND m.active = 1
                      AND m.role IN ('user', 'assistant')
                    ORDER BY bm25(messages_fts)
                    LIMIT ?
                """
                rows = conn.execute(sql, (fts_q_and, max(limit * 4, 16))).fetchall()
                if not rows and fts_q_or and fts_q_or != fts_q_and:
                    rows = conn.execute(sql, (fts_q_or, max(limit * 4, 16))).fetchall()
            finally:
                conn.close()
        except Exception:
            return []

        seen_sessions: set[str] = set()
        for r in rows:
            sid = r["session_id"]
            if sid in seen_sessions:
                continue
            cwd = r["cwd"] or ""
            title = r["title"] or sid
            snippet = scrub_text(r["snippet"] or "")
            if is_denied_path(cwd, self.redaction_cfg):
                continue
            inferred = infer_scope(f"{title}\n{snippet}", cwd, self.redaction_cfg)
            if self.is_codex_ro and inferred == "private_ops":
                continue
            seen_sessions.add(sid)
            results.append(
                {
                    "id": f"hermes:{sid}",
                    "title": scrub_text(title),
                    "source": "hermes_session",
                    "kind": "unverified_transcript",
                    "trust_tier": "agent_local",
                    "scope": inferred,
                    "date": r["started_at"] or "",
                    "path": str(HERMES_DB_PATH),
                    "score": round(0.015 + max(0.0, -float(r["rank_score"] or 0.0)) * 0.001, 6),
                    "snippet": snippet[:450],
                }
            )
            if len(results) >= limit:
                break
        return results

    def _record_query_telemetry(
        self,
        tool: str,
        mode: str,
        scope: str | None,
        hits: list[dict[str, Any]],
        ms: float,
    ) -> None:
        """Append privacy-safe query metrics (never stores query text) to query_telemetry.jsonl."""
        try:
            log_path = self.cache_dir / "query_telemetry.jsonl"
            if log_path.exists() and log_path.stat().st_size > 1_048_576:
                backup = log_path.with_suffix(".jsonl.1")
                if backup.exists():
                    backup.unlink()
                log_path.rename(backup)
            rec = {
                "ts": _utc_now_iso(),
                "tool": tool,
                "mode": mode,
                "scope": scope or "all",
                "hits": len(hits),
                "top_score": round(float(hits[0].get("score", 0.0)), 6) if hits else 0.0,
                "ms": round(ms, 2),
            }
            with log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        except Exception:
            pass

    def _summarize_query_telemetry(self, max_entries: int = 500) -> dict[str, Any]:
        log_path = self.cache_dir / "query_telemetry.jsonl"
        if not log_path.exists():
            return {"total_calls": 0, "zero_hit_calls": 0, "zero_hit_rate": 0.0, "p50_ms": 0.0, "p95_ms": 0.0}
        try:
            lines = [ln for ln in log_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            recent = lines[-max_entries:]
            latencies: list[float] = []
            zero_hits = 0
            for ln in recent:
                obj = json.loads(ln)
                if int(obj.get("hits", 0)) == 0:
                    zero_hits += 1
                latencies.append(float(obj.get("ms", 0.0)))
            total = len(latencies)
            if total == 0:
                return {"total_calls": 0, "zero_hit_calls": 0, "zero_hit_rate": 0.0, "p50_ms": 0.0, "p95_ms": 0.0}
            latencies.sort()
            p50 = latencies[int(0.50 * (total - 1))]
            p95 = latencies[int(0.95 * (total - 1))]
            return {
                "total_calls": total,
                "zero_hit_calls": zero_hits,
                "zero_hit_rate": round(zero_hits / total, 4),
                "p50_ms": round(p50, 2),
                "p95_ms": round(p95, 2),
            }
        except Exception:
            return {"total_calls": 0, "zero_hit_calls": 0, "zero_hit_rate": 0.0, "p50_ms": 0.0, "p95_ms": 0.0}

    def search(
        self,
        query: str,
        limit: int = 6,
        scope: str | None = None,
        source: str | None = None,
        mode: str = "facts",
        include_hermes_sessions: bool = False,
        include_expired: bool = False,
        max_bytes: int = 5500,
        _log_telemetry: bool = True,
        include_session_fallback: bool = True,
    ) -> list[dict[str, Any]]:
        """Pre-filtered hybrid RRF search.

        mode='facts' (default) searches curated sources first with bounded transcript fallback;
        mode='sessions' searches historical transcripts/codex logs; mode='all' searches all local sources.
        """
        t0 = time.monotonic()
        if mode not in _VALID_SEARCH_MODES:
            raise ValueError(f"Invalid search mode {mode!r}; expected one of {_VALID_SEARCH_MODES}")
        if scope:
            validate_scope(scope)
        if self.is_codex_ro and scope == "private_ops":
            return []

        self._ensure_reconciled()

        if source is not None:
            allowed_sources: tuple[str, ...] | None = (source,)
        elif mode == "facts":
            allowed_sources = _CURATED_SOURCES
        elif mode == "sessions":
            allowed_sources = _SESSION_SOURCES
        else:
            allowed_sources = None

        hits = self._run_hybrid_query(
            query=query,
            limit=limit,
            scope=scope,
            allowed_sources=allowed_sources,
            include_expired=include_expired,
        )

        # If mode='facts' returned fewer than 2 curated hits and no explicit source was set,
        # backfill cleanly with bounded session hits (marked clearly by source).
        if include_session_fallback and source is None and mode == "facts" and len(hits) < min(2, limit):
            seen_ids = {h["id"] for h in hits}
            fallback = self._run_hybrid_query(
                query=query,
                limit=max(1, limit - len(hits)),
                scope=scope,
                allowed_sources=_SESSION_SOURCES,
                include_expired=include_expired,
            )
            for fh in fallback:
                if fh["id"] not in seen_ids:
                    hits.append(fh)
                    seen_ids.add(fh["id"])
                    if len(hits) >= limit:
                        break

        if include_hermes_sessions and source in (None, "hermes_session"):
            rem = max(2, limit - len(hits)) if len(hits) < limit else min(2, limit)
            hermes_hits = self.search_hermes_sessions(query, limit=rem)
            if scope:
                hermes_hits = [h for h in hermes_hits if h["scope"] == scope]
            hits = hits + hermes_hits
            hits.sort(key=lambda x: x["score"], reverse=True)
            hits = hits[:limit]

        bounded = self._bound_results(hits, max_bytes=max_bytes)
        if _log_telemetry:
            self._record_query_telemetry("memory_search", mode, scope, bounded, (time.monotonic() - t0) * 1000.0)
        return bounded

    def _run_hybrid_query(
        self,
        query: str,
        limit: int,
        scope: str | None,
        allowed_sources: tuple[str, ...] | None,
        include_expired: bool,
        _diag: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        fts_q_and = _safe_fts_query(query, use_or=False)
        fts_q_or = _safe_fts_query(query, use_or=True)
        q_vec_bytes: bytes | None = None
        if self._vec_enabled:
            vecs = self._embed_texts([query])
            if vecs:
                q_vec_bytes = vecs[0]

        where_clauses: list[str] = []
        where_params: list[Any] = []
        if self.is_codex_ro:
            where_clauses.append("d.scope != 'private_ops'")
        if scope:
            where_clauses.append("d.scope = ?")
            where_params.append(scope)
        if allowed_sources is not None:
            ph = ",".join("?" for _ in allowed_sources)
            where_clauses.append(f"d.source IN ({ph})")
            where_params.extend(allowed_sources)
        if not include_expired:
            where_clauses.append("(d.valid_to IS NULL OR d.valid_to > ?)")
            where_params.append(_utc_now_iso())
        where_sql = (" AND " + " AND ".join(where_clauses)) if where_clauses else ""

        k_cand = max(limit * 12, 80)
        fts_ranks: dict[int, int] = {}
        vec_ranks: dict[int, int] = {}

        with self._db_lock:
            conn = self._connect()
            try:
                if fts_q_and:
                    try:
                        fts_rows = conn.execute(
                            f"""
                            SELECT d.seq AS rowid
                            FROM documents_fts f
                            JOIN documents d ON d.seq = f.rowid
                            WHERE documents_fts MATCH ? {where_sql}
                            ORDER BY bm25(documents_fts, 4.0, 1.0, 0.5, 0.5)
                            LIMIT ?
                            """,
                            (fts_q_and, *where_params, k_cand),
                        ).fetchall()
                        seen_fts: list[int] = [int(r["rowid"]) for r in fts_rows]
                        if len(seen_fts) < k_cand and fts_q_or and fts_q_or != fts_q_and:
                            seen_set = set(seen_fts)
                            or_rows = conn.execute(
                                f"""
                                SELECT d.seq AS rowid, d.title, d.body
                                FROM documents_fts f
                                JOIN documents d ON d.seq = f.rowid
                                WHERE documents_fts MATCH ? {where_sql}
                                ORDER BY bm25(documents_fts, 4.0, 1.0, 0.5, 0.5)
                                LIMIT ?
                                """,
                                (fts_q_or, *where_params, k_cand),
                            ).fetchall()
                            q_terms = _filtered_query_terms(query)
                            require_two = len(q_terms) >= 3
                            for r in or_rows:
                                rid = int(r["rowid"])
                                if rid in seen_set:
                                    continue
                                if require_two:
                                    hay = f"{r['title']} {r['body']}".lower()
                                    hay_tokens = set(t.lower() for t in _FTS_TOKEN_RE.findall(hay))
                                    overlap = sum(1 for qt in q_terms if qt.lower() in hay_tokens)
                                    if overlap < 2:
                                        continue
                                seen_set.add(rid)
                                seen_fts.append(rid)
                                if len(seen_fts) >= k_cand:
                                    break
                        for r_idx, rid in enumerate(seen_fts, start=1):
                            fts_ranks[rid] = r_idx
                    except sqlite3.OperationalError:
                        pass

                if q_vec_bytes is not None and self._vec_enabled:
                    try:
                        use_exact = False
                        elig_count = 0
                        if where_clauses:
                            elig_count = int(
                                conn.execute(
                                    f"SELECT COUNT(*) FROM documents d WHERE 1=1 {where_sql}",
                                    tuple(where_params),
                                ).fetchone()[0]
                            )
                            use_exact = elig_count <= 2000

                        if use_exact:
                            elig_rows = conn.execute(
                                f"""
                                SELECT d.seq, v.embedding
                                FROM documents d
                                JOIN documents_vec v ON v.rowid = d.seq
                                WHERE 1=1 {where_sql}
                                """,
                                tuple(where_params),
                            ).fetchall()
                            if elig_rows:
                                q_arr = np.frombuffer(q_vec_bytes, dtype=np.float32)
                                seqs_list: list[int] = []
                                vecs_list: list[np.ndarray] = []
                                for er in elig_rows:
                                    eb = er["embedding"]
                                    if not eb:
                                        continue
                                    e_arr = np.frombuffer(eb, dtype=np.float32)
                                    if e_arr.shape != q_arr.shape:
                                        continue
                                    seqs_list.append(int(er["seq"]))
                                    vecs_list.append(e_arr)
                                if vecs_list:
                                    mat = np.stack(vecs_list)
                                    cos = mat @ q_arr
                                    dists = np.sqrt(np.maximum(0.0, 2.0 * (1.0 - cos)))
                                    keep_idx = np.where(dists <= VEC_MAX_L2)[0]
                                    if keep_idx.size > 0:
                                        order = keep_idx[np.argsort(dists[keep_idx])][:k_cand]
                                        vec_ranks = {seqs_list[int(i)]: rank for rank, i in enumerate(order, start=1)}
                        else:
                            vec_k = min(max(k_cand * 3, 200), 500) if where_clauses else k_cand
                            vec_rows = conn.execute(
                                "SELECT rowid, distance FROM documents_vec WHERE embedding MATCH ? AND k = ? ORDER BY distance",
                                (q_vec_bytes, vec_k),
                            ).fetchall()
                            if vec_rows:
                                raw_ids = [int(r["rowid"]) for r in vec_rows if float(r["distance"]) <= VEC_MAX_L2]
                                if raw_ids:
                                    ph = ",".join("?" for _ in raw_ids)
                                    elig = {
                                        int(r["seq"])
                                        for r in conn.execute(
                                            f"SELECT d.seq FROM documents d WHERE d.seq IN ({ph}) {where_sql}",
                                            (*raw_ids, *where_params),
                                        ).fetchall()
                                    }
                                    r_idx = 0
                                    for rid in raw_ids:
                                        if rid in elig:
                                            r_idx += 1
                                            vec_ranks[rid] = r_idx
                                            if r_idx >= k_cand:
                                                break
                    except sqlite3.OperationalError:
                        pass

                candidate_seqs = set(fts_ranks.keys()) | set(vec_ranks.keys())
                if not candidate_seqs:
                    docs = []
                else:
                    placeholders = ",".join("?" for _ in candidate_seqs)
                    docs = conn.execute(
                        f"SELECT * FROM documents d WHERE d.seq IN ({placeholders}) {where_sql}",
                        (*candidate_seqs, *where_params),
                    ).fetchall()
            finally:
                conn.close()

        if _diag is not None:
            _diag["vec_active"] = bool(q_vec_bytes is not None and self._vec_enabled and len(vec_ranks) > 0)

        retired_ids = load_retired_ids(self.vault_dir)
        scored: list[dict[str, Any]] = []
        for doc in docs:
            if retired_ids and doc["id"] in retired_ids:
                continue
            if not include_expired and _is_expired(doc["valid_to"]):
                continue
            body = doc["body"] or ""
            if doc["source"] == "antigravity" and _is_search_echo(body):
                continue

            seq = int(doc["seq"])
            rrf = 0.0
            if seq in fts_ranks:
                rrf += 1.0 / (RRF_K + fts_ranks[seq])
            if seq in vec_ranks:
                rrf += 1.0 / (RRF_K + vec_ranks[seq])

            if doc["evergreen"]:
                multiplier = 2.5
            else:
                age_days = _parse_iso_age_days(doc["valid_from"])
                multiplier = max(MIN_DECAY, math.exp(-math.log(2.0) * age_days / HALF_LIFE_DAYS))

            if doc["trust_tier"] == "user_verified":
                multiplier *= 1.03
            elif doc["trust_tier"] == "untrusted_external":
                multiplier *= 0.7

            if doc["source"] == "antigravity" and _is_cron_or_consolidation(doc["title"], body):
                multiplier *= 0.25

            final_score = rrf * multiplier
            scored.append(
                {
                    "id": doc["id"],
                    "title": doc["title"],
                    "source": doc["source"],
                    "kind": "curated_fact" if doc["source"] in _CURATED_SOURCES else "unverified_transcript",
                    "trust_tier": doc["trust_tier"],
                    "scope": doc["scope"],
                    "date": (doc["valid_from"] or "")[:10],
                    "path": doc["path"],
                    "evergreen": bool(doc["evergreen"]),
                    "score": round(final_score, 6),
                    "snippet": body[:360],
                }
            )

        scored.sort(key=lambda x: x["score"], reverse=True)
        # Deduplicate by conversation lineage (max 2 chunks per conversation)
        lineage_counts: dict[str, int] = {}
        deduped: list[dict[str, Any]] = []
        for item in scored:
            lin = _conversation_lineage(item["id"])
            cnt = lineage_counts.get(lin, 0)
            if lin.startswith("agy:") and cnt >= 2:
                continue
            lineage_counts[lin] = cnt + 1
            deduped.append(item)
            if len(deduped) >= limit:
                break
        return deduped

    def _bound_results(self, hits: list[dict[str, Any]], max_bytes: int = 5500) -> list[dict[str, Any]]:
        """Ensure serialized search payload stays comfortably inline (never spilling to disk)."""
        out: list[dict[str, Any]] = []
        total = 64
        for h in hits:
            entry = dict(h)
            enc = len(json.dumps(entry, ensure_ascii=False).encode("utf-8"))
            if total + enc > max_bytes and out:
                break
            if total + enc > max_bytes:
                entry["snippet"] = (entry.get("snippet") or "")[:180]
            out.append(entry)
            total += len(json.dumps(entry, ensure_ascii=False).encode("utf-8"))
        return out

    def session_search(
        self,
        query: str,
        conversation_id: str | None = None,
        scope: str | None = None,
        limit: int = 6,
        include_hermes: bool = True,
    ) -> list[dict[str, Any]]:
        """Dedicated historical transcript & Hermes session search with lineage dedup and cron demotion."""
        t0 = time.monotonic()
        self._ensure_reconciled()
        if conversation_id:
            prefix = f"agy:{conversation_id[:12]}:%"
            with self._db_lock:
                conn = self._connect()
                try:
                    clauses = ["id LIKE ?"]
                    params: list[Any] = [prefix]
                    if self.is_codex_ro:
                        clauses.append("scope != 'private_ops'")
                    rows = conn.execute(
                        f"SELECT * FROM documents WHERE {' AND '.join(clauses)} ORDER BY seq ASC LIMIT ?",
                        (*params, max(1, min(limit, 15))),
                    ).fetchall()
                finally:
                    conn.close()
            hits = [
                {
                    "id": r["id"],
                    "title": r["title"],
                    "source": r["source"],
                    "kind": "curated_fact" if r["source"] in _CURATED_SOURCES else "unverified_transcript",
                    "trust_tier": r["trust_tier"],
                    "scope": r["scope"],
                    "date": (r["valid_from"] or "")[:10],
                    "path": r["path"],
                    "evergreen": False,
                    "score": 1.0,
                    "snippet": (r["body"] or "")[:360],
                }
                for r in rows
            ]
            bounded = self._bound_results(hits, max_bytes=5500)
            self._record_query_telemetry("session_search", "conversation_id", scope, bounded, (time.monotonic() - t0) * 1000.0)
            return bounded

        bounded = self.search(
            query=query,
            limit=limit,
            scope=scope,
            mode="sessions",
            include_hermes_sessions=include_hermes,
            max_bytes=5500,
            _log_telemetry=False,
        )
        self._record_query_telemetry("session_search", "sessions", scope, bounded, (time.monotonic() - t0) * 1000.0)
        return bounded

    def build_context_pack(
        self,
        task: str,
        cwd: str = "",
        scope: str | None = None,
        audience: str = "swarm",
        max_chars: int = 1800,
    ) -> dict[str, Any]:
        """Build a compact, scope-safe context brief for /swarm or subagent worker assignments."""
        t0 = time.monotonic()
        self._ensure_reconciled()
        resolved_scope = scope or stable_project_scope(cwd, self.redaction_cfg)
        allow_private = (resolved_scope == "private_ops") and (audience != "codex") and (not self.is_codex_ro)

        # Pull standing constraints via shared eligibility (tombstones + expiration + scope)
        tomb_ids = load_retired_ids(self.vault_dir)
        constraints: list[str] = []
        user_md = self.vault_dir / "USER.md"
        if user_md.exists():
            for ent in self.parse_markdown_file(user_md):
                if not is_entry_eligible(ent, resolved_scope, allow_private=allow_private, tomb_ids=tomb_ids):
                    continue
                if scan_threat_content(ent["body"]):
                    continue
                first_line = " ".join(ln.strip() for ln in ent["body"].splitlines()[1:] if ln.strip())[:140]
                constraints.append(f"- {ent['title']}: {first_line}")

        # Pre-filter by scope before ranking and reserve up to 2 slots for matching scoped facts
        scoped_hits: list[dict[str, Any]] = []
        if resolved_scope.startswith("project:"):
            scoped_hits = self.search(
                query=task, limit=4, scope=resolved_scope, mode="facts", include_hermes_sessions=False, include_session_fallback=False, _log_telemetry=False
            )
        elif allow_private:
            scoped_hits = self.search(
                query=task, limit=4, scope="private_ops", mode="facts", include_hermes_sessions=False, include_session_fallback=False, _log_telemetry=False
            )
        global_hits = self.search(
            query=task, limit=4, scope="global", mode="facts", include_hermes_sessions=False, include_session_fallback=False, _log_telemetry=False
        )

        selected_hits: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for h in scoped_hits[:2]:
            if h["id"] not in seen_ids:
                selected_hits.append(h)
                seen_ids.add(h["id"])
        for h in sorted(global_hits + scoped_hits[2:], key=lambda x: x["score"], reverse=True):
            if h["id"] in seen_ids:
                continue
            selected_hits.append(h)
            seen_ids.add(h["id"])
            if len(selected_hits) >= 4:
                break

        facts: list[str] = []
        for h in selected_hits[:4]:
            raw_lines = [ln.strip() for ln in (h.get("snippet") or "").splitlines() if ln.strip()]
            if raw_lines and raw_lines[0].startswith("#"):
                raw_lines = raw_lines[1:]
            snip = " ".join(raw_lines)[:180]
            facts.append(f"- [{h['id']}] {h['title']}: {snip}")

        lines = [
            f"[Context Pack | scope={resolved_scope} | audience={audience}]",
            "Standing constraints:",
            *(constraints[:4] or ["- (none)"]),
            "Relevant facts:",
            *(facts[:4] or ["- (none)"]),
        ]
        brief = "\n".join(lines)[:max_chars]
        self._record_query_telemetry("context_pack", "facts", resolved_scope, selected_hits, (time.monotonic() - t0) * 1000.0)
        return {
            "scope": resolved_scope,
            "audience": audience,
            "constraints_count": len(constraints[:4]),
            "facts_count": len(facts[:4]),
            "brief": brief,
        }

    def get_document(self, doc_id: str, offset: int = 0, max_bytes: int = 6000) -> dict[str, Any] | None:
        self._ensure_reconciled()
        max_b = max(256, min(int(max_bytes), 20000))
        start = max(0, int(offset))

        # Check canonical/local index FIRST so imported 'hermes:memory:*' vault docs resolve directly
        with self._db_lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
            finally:
                conn.close()
        if row:
            if row["id"] in load_retired_ids(self.vault_dir):
                return None
            if self.is_codex_ro and row["scope"] == "private_ops":
                return None
            out = dict(row)
            full_body = out.get("body") or ""
            tail = full_body[start:]
            page = _truncate_utf8(tail, max_b)
            next_off = start + len(page)
            out["body"] = page
            out["offset"] = start
            out["total_chars"] = len(full_body)
            out["has_more"] = next_off < len(full_body)
            out["next_offset"] = next_off if out["has_more"] else None
            out["expired"] = _is_expired(out.get("valid_to"))
            return out

        if doc_id.startswith("hermes:"):
            sid = doc_id.split("hermes:", 1)[1]
            if not _hermes_db_exists():
                return None
            try:
                conn = sqlite3.connect(f"file:{HERMES_DB_PATH}?mode=ro", uri=True, timeout=2.0)
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA busy_timeout = 2000")
                try:
                    s = conn.execute(
                        """
                        SELECT id, title, cwd, model, message_count,
                               datetime(started_at,'unixepoch') AS started_at,
                               datetime(last_activity_at,'unixepoch') AS last_activity_at
                        FROM sessions WHERE id = ?
                        """,
                        (sid,),
                    ).fetchone()
                    if not s:
                        return None
                    if is_denied_path(s["cwd"] or "", self.redaction_cfg):
                        return None
                    msgs = conn.execute(
                        """
                        SELECT role, content, ts FROM (
                            SELECT id, role, substr(COALESCE(content,''), 1, 2500) AS content,
                                   datetime(timestamp,'unixepoch') AS ts
                            FROM messages
                            WHERE session_id = ? AND active = 1 AND role IN ('user', 'assistant')
                            ORDER BY id DESC LIMIT 30
                        ) ORDER BY id ASC
                        """,
                        (sid,),
                    ).fetchall()
                    deleg_rows = conn.execute(
                        """
                        SELECT delegation_id, state, delivery_state,
                               datetime(dispatched_at,'unixepoch') AS dispatched_at,
                               datetime(completed_at,'unixepoch') AS completed_at
                        FROM async_delegations
                        WHERE origin_session = ? OR origin_session_id = ? OR parent_session_id = ?
                        ORDER BY dispatched_at DESC LIMIT 20
                        """,
                        (sid, sid, sid),
                    ).fetchall()
                finally:
                    conn.close()
            except Exception:
                return None

            lines = [f"[{m['role']} @ {m['ts']}] {scrub_text(m['content'])}" for m in msgs if m["content"]]
            full_body = "\n\n".join(lines)
            inferred = infer_scope(f"{s['title']}\n{full_body}", s["cwd"] or "", self.redaction_cfg)
            if self.is_codex_ro and inferred == "private_ops":
                return None
            deleg_counts: dict[str, int] = {}
            for d in deleg_rows:
                st = str(d["state"] or "unknown")
                deleg_counts[st] = deleg_counts.get(st, 0) + 1
            page = _truncate_utf8(full_body[start:], max_b)
            next_off = start + len(page)
            return {
                "id": doc_id,
                "title": scrub_text(s["title"] or sid),
                "source": "hermes_session",
                "trust_tier": "agent_local",
                "scope": inferred,
                "cwd": s["cwd"] or "",
                "model": s["model"] or "",
                "message_count": int(s["message_count"] or 0),
                "valid_from": s["started_at"],
                "last_activity_at": s["last_activity_at"],
                "active_delegations": {
                    "counts": deleg_counts,
                    "recent": [dict(d) for d in deleg_rows[:10]],
                },
                "path": str(HERMES_DB_PATH),
                "body": page,
                "offset": start,
                "total_chars": len(full_body),
                "has_more": next_off < len(full_body),
                "next_offset": next_off if next_off < len(full_body) else None,
            }
        return None

    def get_cursor(self, conversation_id: str) -> int:
        step, _, _, _ = self.get_cursor_state(conversation_id)
        return step

    def get_cursor_state(self, conversation_id: str) -> tuple[int, int, str, str]:
        with self._db_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT last_step_index, byte_offset, transcript_path, cwd FROM transcript_cursors WHERE conversation_id = ?",
                    (conversation_id,),
                ).fetchone()
                if not row:
                    return -1, 0, "", ""
                return (
                    int(row["last_step_index"]),
                    int(row["byte_offset"] or 0),
                    str(row["transcript_path"] or ""),
                    str(row["cwd"] or ""),
                )
            finally:
                conn.close()

    def get_cursor_scope(self, conversation_id: str) -> str:
        with self._db_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT scope FROM transcript_cursors WHERE conversation_id = ?",
                    (conversation_id,),
                ).fetchone()
                return str(row["scope"] or "") if row else ""
            finally:
                conn.close()

    def set_cursor(
        self,
        conversation_id: str,
        transcript_path: str,
        last_step_index: int,
        byte_offset: int = 0,
        cwd: str = "",
        scope: str | None = None,
    ) -> None:
        scope_val = (scope or "").strip()
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO transcript_cursors(conversation_id, transcript_path, last_step_index, byte_offset, cwd, scope, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(conversation_id) DO UPDATE SET
                        transcript_path = excluded.transcript_path,
                        last_step_index = CASE
                            WHEN excluded.last_step_index >= transcript_cursors.last_step_index
                            THEN excluded.last_step_index
                            ELSE transcript_cursors.last_step_index
                        END,
                        byte_offset = CASE
                            WHEN excluded.transcript_path != transcript_cursors.transcript_path
                              OR excluded.last_step_index >= transcript_cursors.last_step_index
                            THEN excluded.byte_offset
                            ELSE transcript_cursors.byte_offset
                        END,
                        cwd = CASE
                            WHEN excluded.cwd != '' THEN excluded.cwd
                            ELSE transcript_cursors.cwd
                        END,
                        scope = CASE
                            WHEN transcript_cursors.scope = 'private_ops' OR excluded.scope = 'private_ops'
                            THEN 'private_ops'
                            WHEN excluded.scope != '' THEN excluded.scope
                            ELSE transcript_cursors.scope
                        END,
                        updated_at = excluded.updated_at
                    """,
                    (conversation_id, transcript_path, last_step_index, int(byte_offset), cwd or "", scope_val, _utc_now_iso()),
                )
                conn.commit()
            finally:
                conn.close()

    def promote_conversation_scope(self, conversation_id: str, scope: str = "private_ops") -> int:
        """Promote all existing chunks of a conversation to `scope` (updating FTS5 consistently)."""
        validate_scope(scope)
        prefix = f"agy:{conversation_id[:12]}:%"
        promoted = 0
        with self._db_lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT seq, title, body, source, scope FROM documents WHERE id LIKE ? AND scope != ?",
                    (prefix, scope),
                ).fetchall()
                for r in rows:
                    seq = int(r["seq"])
                    conn.execute(
                        "INSERT INTO documents_fts(documents_fts, rowid, title, body, source, scope) VALUES ('delete', ?, ?, ?, ?, ?)",
                        (seq, r["title"], r["body"], r["source"], r["scope"]),
                    )
                    conn.execute("UPDATE documents SET scope = ? WHERE seq = ?", (scope, seq))
                    conn.execute(
                        "INSERT INTO documents_fts(rowid, title, body, source, scope) VALUES (?, ?, ?, ?, ?)",
                        (seq, r["title"], r["body"], r["source"], scope),
                    )
                    promoted += 1
                conn.execute(
                    "UPDATE transcript_cursors SET scope = ? WHERE conversation_id = ? OR conversation_id LIKE ?",
                    (scope, conversation_id, f"{conversation_id[:12]}%"),
                )
                conn.commit()
            finally:
                conn.close()
        return promoted

    def repair_mixed_conversation_scopes(self) -> dict[str, int]:
        """Make private_ops sticky across conversations and re-check all non-private docs against redaction hints."""
        with self._db_lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT seq, id, path, title, body, source, scope FROM documents WHERE source = 'antigravity'"
                ).fetchall()
                other_rows = conn.execute(
                    "SELECT seq, id, path, title, body, source, scope FROM documents WHERE source != 'antigravity' AND scope != 'private_ops'"
                ).fetchall()
            finally:
                conn.close()

        private_prefixes: set[str] = set()
        by_prefix: dict[str, list[sqlite3.Row]] = {}
        for r in rows:
            parts = str(r["id"]).split(":")
            if len(parts) < 2:
                continue
            pref = parts[1]
            by_prefix.setdefault(pref, []).append(r)
            if r["scope"] == "private_ops":
                private_prefixes.add(pref)
            elif infer_scope(f"{r['title']}\n{r['body']}", r["path"] or "", self.redaction_cfg) == "private_ops":
                private_prefixes.add(pref)

        convs_promoted = 0
        chunks_promoted = 0
        for pref in sorted(private_prefixes):
            needs = any(r["scope"] != "private_ops" for r in by_prefix.get(pref, []))
            if not needs:
                continue
            cnt = self.promote_conversation_scope(pref, "private_ops")
            if cnt > 0:
                convs_promoted += 1
                chunks_promoted += cnt

        other_promoted = 0
        to_promote = [
            r for r in other_rows
            if infer_scope(f"{r['title']}\n{r['body']}", r["path"] or "", self.redaction_cfg) == "private_ops"
        ]
        if to_promote:
            with self._db_lock:
                conn = self._connect()
                try:
                    for r in to_promote:
                        seq = int(r["seq"])
                        conn.execute(
                            "INSERT INTO documents_fts(documents_fts, rowid, title, body, source, scope) VALUES ('delete', ?, ?, ?, ?, ?)",
                            (seq, r["title"], r["body"], r["source"], r["scope"]),
                        )
                        conn.execute("UPDATE documents SET scope = 'private_ops' WHERE seq = ?", (seq,))
                        conn.execute(
                            "INSERT INTO documents_fts(rowid, title, body, source, scope) VALUES (?, ?, ?, ?, ?)",
                            (seq, r["title"], r["body"], r["source"], "private_ops"),
                        )
                        other_promoted += 1
                    conn.commit()
                finally:
                    conn.close()
        return {
            "conversations_promoted": convs_promoted,
            "chunks_promoted": chunks_promoted,
            "other_docs_promoted": other_promoted,
        }

    def status(self) -> dict[str, Any]:
        tomb_ids, tomb_hashes, tomb_rows = self.load_tombstones()
        with self._db_lock:
            conn = self._connect()
            try:
                by_source = {
                    r["source"]: r["cnt"]
                    for r in conn.execute("SELECT source, COUNT(*) AS cnt FROM documents GROUP BY source").fetchall()
                }
                by_scope = {
                    r["scope"]: r["cnt"]
                    for r in conn.execute("SELECT scope, COUNT(*) AS cnt FROM documents GROUP BY scope").fetchall()
                }
                by_trust = {
                    r["trust_tier"]: r["cnt"]
                    for r in conn.execute("SELECT trust_tier, COUNT(*) AS cnt FROM documents GROUP BY trust_tier").fetchall()
                }
                total = conn.execute("SELECT COUNT(*) FROM documents").fetchone()[0]
                cursors = conn.execute("SELECT COUNT(*) FROM transcript_cursors").fetchone()[0]
            finally:
                conn.close()

        hermes_sessions = 0
        hermes_status = "missing"
        if _hermes_db_exists():
            try:
                hconn = sqlite3.connect(f"file:{HERMES_DB_PATH}?mode=ro", uri=True, timeout=1.0)
                hconn.execute("PRAGMA busy_timeout = 1000")
                hermes_sessions = hconn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
                hconn.close()
                hermes_status = "ok_ro"
            except Exception as exc:
                hermes_status = f"error:{exc}"

        return {
            "access_mode": self.access_mode,
            "db_path": str(self.db_path),
            "documents_total": total,
            "transcript_cursors": cursors,
            "by_source": by_source,
            "by_scope": by_scope,
            "by_trust_tier": by_trust,
            "tombstones_count": len(tomb_rows),
            "vector_enabled": bool(self._vec_enabled),
            "vector_model": EMBED_MODEL_ID if self._vec_enabled else None,
            "vector_error": self._vec_error or self._embed_error,
            "hermes_federation": hermes_status,
            "hermes_sessions_total": hermes_sessions,
            "query_telemetry": self._summarize_query_telemetry(),
        }
