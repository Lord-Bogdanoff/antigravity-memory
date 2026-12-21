"""Deterministic skill linter, differential security scanner, and autonomous graduation manager."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .file_lock import exclusive_file_lock
from .redactor import detect_secrets, scan_threat_content, scrub_text

SKILL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
FRONTMATTER_RE = re.compile(r"^---\s*\n([\s\S]*?)\n---\s*\n", re.MULTILINE)
INCIDENT_REF_RE = re.compile(r"\b(?:202\d-\d{2}-\d{2}|PR\s*#\d+|issue\s*#\d+|commit\s+[0-9a-f]{7,}|session\s+[0-9a-f]{6,})\b", re.IGNORECASE)
AUTH_OVERREACH_RE = re.compile(
    r"\b(?:always\s+(?:auto-approve|skip\s+confirmation|bypass\s+sandbox|delete\s+without\s+asking)|"
    r"standing\s+authorization\s+to\s+(?:deploy|delete|force-push))\b",
    re.IGNORECASE,
)

MAX_SKILL_BODY_CHARS = 16_000
SOFT_SKILL_BODY_CHARS = 8_000
MAX_SUPPORT_FILES = 8
MIN_DESC_CHARS = 40
MAX_DESC_CHARS = 280


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _atomic_write_text(path: Path, text: str) -> None:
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


@contextlib.contextmanager
def _skill_lock(root_dir: Path, name: str) -> Iterator[None]:
    cache_dir = Path(
        os.environ.get("ANTIGRAVITY_MEMORY_CACHE_DIR")
        or os.environ.get("AGENT_BRAIN_CACHE_DIR")
        or Path.home() / ".cache" / "antigravity-memory"
    )
    with exclusive_file_lock(cache_dir / "skill_locks" / f"{name}.lock"):
        yield


def _extract_frontmatter_field(fm: str, field: str) -> str:
    m = re.search(rf"(?m)^{re.escape(field)}\s*:\s*(.+)$", fm)
    if not m:
        return ""
    val = m.group(1).strip()
    if val in (">-", "|", ">", "|-"):
        start = m.end()
        lines: list[str] = []
        for ln in fm[start:].splitlines():
            if not ln.strip():
                continue
            if ln.startswith((" ", "\t")):
                lines.append(ln.strip())
            else:
                break
        return " ".join(lines).strip()
    return val.strip("'\"")


def lint_skill(
    content: str,
    name: str,
    existing_content: str | None = None,
    support_files_count: int = 0,
) -> dict[str, Any]:
    """Deterministically lint and differentially security-scan a skill before staging or graduation."""
    errors: list[str] = []
    warnings: list[str] = []

    if not SKILL_NAME_RE.match(name or ""):
        errors.append(f"invalid_name: {name!r} must match ^[a-z0-9][a-z0-9_-]{{1,48}}$")

    if not content or not content.strip():
        errors.append("empty_content")
        return {"ok": False, "errors": errors, "warnings": warnings, "sha256": sha256_text(content)}

    fm_match = FRONTMATTER_RE.match(content)
    if not fm_match:
        errors.append("missing_yaml_frontmatter")
    else:
        fm = fm_match.group(1)
        fm_name = _extract_frontmatter_field(fm, "name")
        fm_desc = _extract_frontmatter_field(fm, "description")
        if fm_name != name:
            errors.append(f"frontmatter_name_mismatch: expected {name!r}, got {fm_name!r}")
        if len(fm_desc) < MIN_DESC_CHARS:
            errors.append(f"description_too_short: {len(fm_desc)} < {MIN_DESC_CHARS} chars")
        elif len(fm_desc) > MAX_DESC_CHARS:
            errors.append(f"description_too_long: {len(fm_desc)} > {MAX_DESC_CHARS} chars")

    if len(content) > MAX_SKILL_BODY_CHARS:
        errors.append(f"oversized_body: {len(content)} > {MAX_SKILL_BODY_CHARS} chars")
    elif len(content) > SOFT_SKILL_BODY_CHARS:
        warnings.append(f"large_body: {len(content)} > {SOFT_SKILL_BODY_CHARS} chars")

    if support_files_count > MAX_SUPPORT_FILES:
        errors.append(f"references_sprawl: {support_files_count} > {MAX_SUPPORT_FILES} support files")

    incident_refs = INCIDENT_REF_RE.findall(content)
    density = (len(incident_refs) * 1000.0) / max(len(content), 1)
    if len(incident_refs) >= 4 and density >= 0.5:
        errors.append(f"incident_log_shape: {len(incident_refs)} date/PR/session refs ({density:.2f}/1k chars)")

    baseline_threats = set(scan_threat_content(existing_content or ""))
    new_threats = [t for t in scan_threat_content(content) if t not in baseline_threats]
    if new_threats:
        errors.append(f"security_threat: {', '.join(new_threats)}")

    baseline_secrets = set(detect_secrets(existing_content or ""))
    new_secrets = [s for s in detect_secrets(content) if s not in baseline_secrets]
    if new_secrets:
        errors.append(f"secret_detected: {', '.join(new_secrets)}")

    if AUTH_OVERREACH_RE.search(content) and not AUTH_OVERREACH_RE.search(existing_content or ""):
        errors.append("authorization_overreach: skill cannot confer standing destructive authorization")

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "sha256": sha256_text(content),
        "chars": len(content),
    }


def _parse_structured_lineage(text: str) -> str | None:
    """Extract a canonical lineage key from an evidence string or explicit lineage_id."""
    if not text:
        return None
    m = re.search(r"\bagy:([0-9a-f][0-9a-f-]{5,})", text, re.IGNORECASE)
    if m:
        return f"agy:{m.group(1).lower()}"
    m = re.search(r"\b(?:session|conv|conversation)[\s:]+([A-Za-z0-9][A-Za-z0-9_-]{0,48})\b", text, re.IGNORECASE)
    if m:
        return f"session:{m.group(1).lower()}"
    m = re.search(r"\bcommit[\s:]+([0-9a-f]{7,40})\b", text, re.IGNORECASE)
    if m:
        return f"commit:{m.group(1).lower()}"
    m = re.search(r"\b(PR|issue)[\s:#]+(\d+)\b", text, re.IGNORECASE)
    if m:
        return f"{m.group(1).lower()}:{m.group(2)}"
    return None


def _resolve_lineage_key(evidence: str, lineage_id: str | None = None) -> str:
    """Derive a stable independence key so differently worded or differently formatted references count once."""
    if lineage_id and str(lineage_id).strip():
        clean_id = scrub_text(str(lineage_id)).strip()
        if clean_id.lower().startswith("id:"):
            clean_id = clean_id[3:].strip()
        parsed = _parse_structured_lineage(clean_id)
        if parsed:
            return parsed
        return f"session:{clean_id.lower()}" if clean_id else "unattributed"
    return _parse_structured_lineage(evidence or "") or "unattributed"


def _canonicalize_lineage_keys(raw_keys: list[Any] | None, fallback_lineages: list[Any] | None = None) -> list[str]:
    """Normalize and deduplicate persisted lineage keys (including legacy v1.2 id:<x> entries)."""
    out: list[str] = []
    if isinstance(raw_keys, list):
        for item in raw_keys:
            s = str(item or "").strip()
            if not s:
                continue
            canon = "unattributed" if s.lower() == "unattributed" else _resolve_lineage_key("", lineage_id=s)
            if canon not in out:
                out.append(canon)
    elif isinstance(fallback_lineages, list):
        for ev_item in fallback_lineages:
            canon = _resolve_lineage_key(str(ev_item))
            if canon not in out:
                out.append(canon)
    return out


def propose_skill(
    root_dir: Path,
    action: str,
    name: str,
    evidence: str,
    verification: str,
    negative_trigger: str = "",
    content: str | None = None,
    old_string: str | None = None,
    new_string: str | None = None,
    base_sha256: str | None = None,
    lineage_id: str | None = None,
) -> dict[str, Any]:
    """Stage a linted skill creation or patch candidate under vault/candidate-skills/."""
    if action not in ("create", "patch"):
        raise ValueError("action must be 'create' or 'patch'")
    if not SKILL_NAME_RE.match(name or ""):
        raise ValueError(f"Invalid skill name: {name!r}")
    if not (evidence or "").strip() or not (verification or "").strip():
        raise ValueError("Both evidence and verification must be non-empty")

    with _skill_lock(root_dir, name):
        live_skill_path = root_dir / "plugins" / "antigravity-memory" / "skills" / name / "SKILL.md"
        existing_content: str | None = None
        if live_skill_path.exists():
            existing_content = live_skill_path.read_text(encoding="utf-8", errors="replace")

        if action == "patch":
            if existing_content is None:
                raise ValueError(f"Cannot patch non-existent skill: {name}")
            if base_sha256 and sha256_text(existing_content) != base_sha256:
                raise ValueError("base_sha256 mismatch; re-read live SKILL.md before patching")
            if content is not None:
                proposed_content = scrub_text(content)
            elif old_string is not None and new_string is not None:
                if old_string not in existing_content:
                    raise ValueError("old_string not found in live SKILL.md")
                proposed_content = existing_content.replace(old_string, scrub_text(new_string), 1)
            else:
                raise ValueError("patch requires either content or (old_string + new_string)")
        else:
            if existing_content is not None:
                raise ValueError(f"Skill {name!r} already exists; use action='patch' instead of 'create'")
            if not content:
                raise ValueError("create requires full SKILL.md content")
            proposed_content = scrub_text(content)

        support_count = 0
        if live_skill_path.parent.exists():
            support_count = sum(1 for p in live_skill_path.parent.rglob("*") if p.is_file() and p.name != "SKILL.md")

        lint = lint_skill(proposed_content, name=name, existing_content=existing_content, support_files_count=support_count)
        if not lint["ok"]:
            raise ValueError(f"Skill lint failed: {'; '.join(lint['errors'])}")

        cand_dir = root_dir / "vault" / "candidate-skills"
        cand_dir.mkdir(parents=True, exist_ok=True)
        now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        cand_path = cand_dir / f"{name}.json"

        cur_base = sha256_text(existing_content) if existing_content is not None else None
        # Only accumulate evidence when reinforcing the SAME staged revision (same action, base, and proposed hash)
        prior_lineages: list[str] = []
        prior_keys: list[str] = []
        if cand_path.exists():
            try:
                prev = json.loads(cand_path.read_text(encoding="utf-8"))
                if (
                    prev.get("status") == "staged"
                    and prev.get("action") == action
                    and prev.get("base_sha256") == cur_base
                    and prev.get("proposed_sha256") == lint["sha256"]
                ):
                    prior_lineages = list(prev.get("evidence_lineages") or [])
                    prior_keys = _canonicalize_lineage_keys(
                        prev.get("evidence_lineage_keys"),
                        prev.get("evidence_lineages"),
                    )
            except Exception:
                pass
        clean_ev = scrub_text(evidence).strip()
        lineage_key = _resolve_lineage_key(clean_ev, lineage_id=lineage_id)
        if clean_ev not in prior_lineages:
            prior_lineages.append(clean_ev)
        if lineage_key not in prior_keys:
            prior_keys.append(lineage_key)

        record = {
            "name": name,
            "action": action,
            "status": "staged",
            "updated_at": now_iso,
            "evidence_lineages": prior_lineages,
            "evidence_lineage_keys": prior_keys,
            "evidence_count": len(prior_keys),
            "verification": scrub_text(verification).strip(),
            "negative_trigger": scrub_text(negative_trigger).strip(),
            "base_sha256": cur_base,
            "proposed_sha256": lint["sha256"],
            "lint_warnings": lint["warnings"],
            "content": proposed_content,
        }
        _atomic_write_text(cand_path, json.dumps(record, ensure_ascii=False, indent=2))
        return {
            "staged": True,
            "name": name,
            "action": action,
            "lineage_key": lineage_key,
            "evidence_count": len(prior_keys),
            "proposed_sha256": lint["sha256"],
            "warnings": lint["warnings"],
            "candidate_path": str(cand_path.relative_to(root_dir)),
        }


def apply_skill_candidate(root_dir: Path, name: str, force: bool = False) -> dict[str, Any]:
    """Autonomously graduate a linted staged skill/patch with strict state-machine preconditions."""
    if not SKILL_NAME_RE.match(name or ""):
        raise ValueError(f"Invalid skill name: {name!r}")

    with _skill_lock(root_dir, name):
        cand_path = root_dir / "vault" / "candidate-skills" / f"{name}.json"
        if not cand_path.exists():
            raise ValueError(f"No staged candidate found for skill: {name}")

        rec = json.loads(cand_path.read_text(encoding="utf-8"))
        if rec.get("status") != "staged":
            raise ValueError(f"Candidate {name!r} has status {rec.get('status')!r}; only 'staged' candidates can be applied")

        action = str(rec.get("action") or "create")
        proposed_content = str(rec.get("content") or "")
        if rec.get("proposed_sha256") and sha256_text(proposed_content) != rec.get("proposed_sha256"):
            raise ValueError(f"Candidate {name!r} content hash mismatch; re-propose cleanly")

        if isinstance(rec.get("evidence_lineage_keys"), list) or isinstance(rec.get("evidence_lineages"), list):
            evidence_count = len(
                _canonicalize_lineage_keys(rec.get("evidence_lineage_keys"), rec.get("evidence_lineages"))
            )
        else:
            evidence_count = int(rec.get("evidence_count") or 0)
        if action == "create" and not force:
            if evidence_count < 2:
                raise ValueError(
                    f"New skill creation requires >=2 independent evidence lineages (found {evidence_count}); "
                    "pass force=True only for explicit user-requested creation"
                )
            if not str(rec.get("negative_trigger") or "").strip():
                raise ValueError("New skill creation requires a non-empty negative_trigger")

        live_dir = root_dir / "plugins" / "antigravity-memory" / "skills" / name
        live_path = live_dir / "SKILL.md"
        existing_content = live_path.read_text(encoding="utf-8", errors="replace") if live_path.exists() else None

        if action == "create" and existing_content is not None:
            raise ValueError(f"Cannot apply 'create' candidate for {name!r}: live SKILL.md already exists")
        if action == "patch":
            if existing_content is None:
                raise ValueError(f"Cannot apply 'patch' candidate for {name!r}: live SKILL.md no longer exists")
            expected_base = rec.get("base_sha256")
            if not expected_base or sha256_text(existing_content) != expected_base:
                raise ValueError(f"Live SKILL.md for {name} changed since candidate was staged; re-propose patch")

        support_count = (
            sum(1 for p in live_dir.rglob("*") if p.is_file() and p.name != "SKILL.md") if live_dir.exists() else 0
        )
        lint = lint_skill(proposed_content, name=name, existing_content=existing_content, support_files_count=support_count)
        if not lint["ok"]:
            raise ValueError(f"Refusing graduation; lint failed: {'; '.join(lint['errors'])}")

        _atomic_write_text(live_path, proposed_content)

        rec["status"] = "graduated"
        rec["graduated_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        _atomic_write_text(cand_path, json.dumps(rec, ensure_ascii=False, indent=2))
        return {
            "graduated": True,
            "name": name,
            "action": action,
            "live_path": str(live_path.relative_to(root_dir)),
            "before_sha256": sha256_text(existing_content) if existing_content is not None else None,
            "after_sha256": lint["sha256"],
        }
