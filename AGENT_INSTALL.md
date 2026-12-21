# Agent Installation Runbook

> **For AI Agents:** Follow Steps 1–8 to install **Antigravity Memory** on a fresh setup, or jump straight to **[Upgrading an Existing Installation](#upgrading-an-existing-installation)** to update an existing install. All steps are idempotent and non-destructive. Do not overwrite existing `vault/USER.md`, `vault/MEMORY.md`, `config/redaction.json`, or unrelated entries in `~/.gemini/config/plugins.json`.
>
> **Windows note:** Replace `.venv/bin/python` with `.venv/Scripts/python.exe` in all commands and rendered JSON configs (`mcp_config.json`, `hooks.json`, `sidecar.json`), use forward slashes in JSON paths (e.g. `C:/Users/<you>/antigravity-memory`), and use a three-slash `file:///` URI in `workspace_uris` (e.g. `file:///C:/Users/<you>/antigravity-memory`).

## 1. Choose Install Directory & Clone

Use `~/antigravity-memory` unless the user specifies another directory (`INSTALL_DIR`).

```bash
git clone https://github.com/Lord-Bogdanoff/antigravity-memory.git ~/antigravity-memory
```

Resolve `INSTALL_DIR` to its absolute path (for example, `realpath ~/antigravity-memory`).

## 2. Create `.venv` and Install Dependencies

Requires Python 3.10+ (Python 3.12 recommended). Prefer `uv` if available, otherwise use `python3 -m venv`:

```bash
cd "$INSTALL_DIR"
if command -v uv >/dev/null 2>&1; then
  uv venv --python 3.12 .venv || uv venv .venv
  uv pip install --python .venv/bin/python -r requirements.txt
else
  python3 -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -r requirements.txt
fi
```

## 3. Initialize Local Config & Starter Vault (Non-Destructive)

Only copy `.example` templates when the target file does not already exist:

- `config/redaction.example.json` → `config/redaction.json`
- `vault/USER.example.md` → `vault/USER.md`
- `vault/MEMORY.example.md` → `vault/MEMORY.md`
- Ensure `vault/tombstones.jsonl` exists (create an empty file if missing).

## 4. Render Plugin Configs (`mcp_config.json` and `hooks.json`)

Read the two templates in `plugins/antigravity-memory/` and replace every `{{INSTALL_DIR}}` with the absolute `INSTALL_DIR` path:

- `plugins/antigravity-memory/mcp_config.example.json` → `plugins/antigravity-memory/mcp_config.json`
- `plugins/antigravity-memory/hooks.example.json` → `plugins/antigravity-memory/hooks.json`

## 5. Cache the Local Embedding Model for Offline Use

Pre-download `minishlab/potion-retrieval-32M` into `~/.cache/antigravity-memory/hf_cache` so future searches run 100% offline:

```bash
HF_HOME="$HOME/.cache/antigravity-memory/hf_cache" \
HF_HUB_CACHE="$HOME/.cache/antigravity-memory/hf_cache/hub" \
"$INSTALL_DIR/.venv/bin/python" -c 'from model2vec import StaticModel; StaticModel.from_pretrained("minishlab/potion-retrieval-32M")'
```

## 6. Register the Plugin in `~/.gemini/config/plugins.json`

Read `~/.gemini/config/plugins.json` (create `{"entries": []}` if it does not exist). Append `{"path": "<INSTALL_DIR>/plugins"}` to `entries` if an equivalent path is not already present. Preserve all other entries intact.

## 7. Optional: Enable Hands-Free Nightly Consolidation

Only perform this step if the user asks for scheduled nightly memory consolidation / skill graduation. Ask for (or infer) their IANA timezone (`<TZ>`, e.g., `America/New_York`), then create `~/.gemini/config/sidecars/nightly-memory-consolidation/sidecar.json`:

```json
{
  "builtin": "schedule",
  "args": [
    "CRON_TZ=<TZ> 0 3 * * *",
    "agentapi",
    "new-conversation",
    "--model=gemini-helium-xhigh",
    "--",
    "Run autonomous hands-free nightly memory consolidation and skill graduation for <INSTALL_DIR> following <INSTALL_DIR>/plugins/antigravity-memory/skills/memory-consolidate/SKILL.md. Steps: (1) Run `<INSTALL_DIR>/.venv/bin/python <INSTALL_DIR>/scripts/consolidate.py --dry-run` (review `skill_usage` and `vault_hygiene`). (2) Paginate `memory_recent(since_seq=...)` using `~/.cache/antigravity-memory/consolidation_watermark.json` (default 0; advance using `next_seq`, never skipping unprocessed pages to `head_seq`), call `memory_list_candidates(status=\"pending\")`, and inspect `<INSTALL_DIR>/vault/candidate-skills/`. (3) Apply surgical updates via `memory_patch`, keep global `MEMORY.md` compact (target <=18 entries, merge overlapping policies and flag/patch stale `USER.md` contradictions backed by explicit user directives), promote verified durable facts via `memory_add(..., evergreen=True, trust_tier=\"agent_local\")` (use `user_verified` ONLY for explicit user statements), resolve processed candidates via `memory_resolve_candidate`, and `memory_revoke` superseded entries. Never promote `untrusted_external` content and never mix `private_ops` into `global`. (4) Autonomously patch existing skills (prioritizing high-traffic skills from `skill_usage`) or graduate linted umbrella skills via `skill_propose` + `skill_apply` when evidence & verification criteria are met (default to no-op if nothing qualifies). (5) Run `<INSTALL_DIR>/.venv/bin/python <INSTALL_DIR>/scripts/consolidate.py --commit`, and ONLY AFTER it succeeds update `~/.cache/antigravity-memory/consolidation_watermark.json` to the last processed `next_seq`. Output a concise summary."
  ],
  "restart_policy": "always",
  "display_name": "Nightly Memory Consolidation",
  "description": "Every day at 3:00 AM (<TZ>), runs hands-free sleep-time memory consolidation and linted skill graduation.",
  "agent_permissions": {
    "workspace_uris": ["file://<INSTALL_DIR>"],
    "access_grants": [
      "command(<INSTALL_DIR>/.venv/bin/python <INSTALL_DIR>/scripts/consolidate.py)",
      "mcp(antigravity-memory_antigravity-memory/memory_search)",
      "mcp(antigravity-memory_antigravity-memory/session_search)",
      "mcp(antigravity-memory_antigravity-memory/memory_recent)",
      "mcp(antigravity-memory_antigravity-memory/memory_get)",
      "mcp(antigravity-memory_antigravity-memory/memory_add)",
      "mcp(antigravity-memory_antigravity-memory/memory_patch)",
      "mcp(antigravity-memory_antigravity-memory/memory_propose)",
      "mcp(antigravity-memory_antigravity-memory/memory_list_candidates)",
      "mcp(antigravity-memory_antigravity-memory/memory_resolve_candidate)",
      "mcp(antigravity-memory_antigravity-memory/memory_revoke)",
      "mcp(antigravity-memory_antigravity-memory/memory_status)",
      "mcp(antigravity-memory_antigravity-memory/skill_propose)",
      "mcp(antigravity-memory_antigravity-memory/skill_apply)",
      "read_file(<INSTALL_DIR>/vault)",
      "read_file(<INSTALL_DIR>/plugins/antigravity-memory/skills)",
      "read_file(<HOME>/.cache/antigravity-memory/consolidation_watermark.json)",
      "write_file(<HOME>/.cache/antigravity-memory/consolidation_watermark.json)",
      "read_file(<HOME>/.cache/antigravity-memory/skill_usage.json)"
    ]
  }
}
```

Replace `<INSTALL_DIR>`, `<HOME>`, and `<TZ>` with the user's actual absolute paths and timezone.

## 8. Verify Before Reporting Done

Run both diagnostic checks and verify both pass with zero failures:

```bash
"$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/doctor.py"
"$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/test_memory.py"
"$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/eval_retrieval.py"
```

Once all three report `PASS`, inform the user to **restart Google Antigravity** so the plugin, hooks, and MCP server activate, and offer to help them customize `vault/USER.md` and `config/redaction.json`.

---

## Upgrading an Existing Installation

Use this procedure when **Antigravity Memory** is already installed and you need to update it to the latest version (including v1.1 hybrid ranking fixes, sticky `private_ops` conversation scoping, real `tool_calls` extraction, and privacy-safe query telemetry).

### 1. Locate the Existing `INSTALL_DIR`

Read `~/.gemini/config/plugins.json` and find the entry ending in `antigravity-memory/plugins` (its parent directory is `INSTALL_DIR`; default fallback `~/antigravity-memory`). Resolve it to an absolute path.

### 2. Pull the Latest Code (Non-Destructive)

User-local files (`vault/USER.md`, `vault/MEMORY.md`, `vault/tombstones.jsonl`, `config/redaction.json`, `plugins/antigravity-memory/mcp_config.json`, and `plugins/antigravity-memory/hooks.json`) are gitignored and preserved automatically. Check local status first:

```bash
git -C "$INSTALL_DIR" status --short
git -C "$INSTALL_DIR" fetch origin
```

- If clean (or only untracked local files):
  ```bash
  git -C "$INSTALL_DIR" pull --ff-only origin main
  ```
- If the user has committed local vault or skill edits on `main`:
  ```bash
  git -C "$INSTALL_DIR" pull --rebase --autostash origin main
  ```

Never overwrite or delete `vault/USER.md`, `vault/MEMORY.md`, `vault/tombstones.jsonl`, or `config/redaction.json`.

### 3. Sync Python Dependencies in `.venv`

```bash
cd "$INSTALL_DIR"
if command -v uv >/dev/null 2>&1; then
  uv pip install --python .venv/bin/python -r requirements.txt
else
  .venv/bin/python -m pip install -r requirements.txt
fi
```

### 4. Reconcile Plugin Configs & Optional Nightly Sidecar

- Diff `plugins/antigravity-memory/hooks.json` against `hooks.example.json` and `mcp_config.json` against `mcp_config.example.json`. Add any newly introduced hook entries while preserving custom paths or environment variables.
- If `~/.gemini/config/sidecars/nightly-memory-consolidation/sidecar.json` exists, update its prompt and `access_grants` to match the template in Step 7 above (in particular, add `"read_file(<HOME>/.cache/antigravity-memory/skill_usage.json)"` and the evergreen compaction instruction) while preserving the user's `<INSTALL_DIR>`, `<HOME>`, and `<TZ>`.

### 5. Migrate Index, Repair Scopes & Re-Chunk Legacy Transcripts

Run the single idempotent migration command:

```bash
"$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/consolidate.py" --rechunk-oversized
```

This automatically:
- Applies SQLite schema auto-migrations (including the sticky `transcript_cursors.scope` column).
- Enforces sticky `private_ops` across all existing conversations and re-evaluates non-private documents against your current `config/redaction.json` hints.
- Re-chunks legacy `>5 KB` or `[tool:GENERIC]` transcript entries using real `PLANNER_RESPONSE.tool_calls` markers.

Review the printed `vault_hygiene` summary: if `session_start_manifest_bytes` is close to `2600` or `evergreen_by_scope.global` exceeds ~18 entries, offer to compact overlapping `vault/MEMORY.md` entries (via `memory_patch` + `memory_revoke`) and reconcile any stale contradictions in `vault/USER.md`.

### 6. Verify & Restart

```bash
"$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/doctor.py"
"$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/test_memory.py"
"$INSTALL_DIR/.venv/bin/python" "$INSTALL_DIR/scripts/eval_retrieval.py"
```

Once all three report `PASS` (with `mixed_scope_conversations: 0` in the `consolidate.py` output), tell the user to **restart Google Antigravity** (or reload MCP servers) so the running `antigravity-memory` MCP server loads the updated code.
