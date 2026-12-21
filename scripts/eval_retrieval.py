#!/usr/bin/env python3
"""Deterministic offline retrieval benchmark (positive + negative cases) for Antigravity Memory."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

CODE_ROOT = Path(__file__).resolve().parents[1]
if str(CODE_ROOT) not in sys.path:
    sys.path.insert(0, str(CODE_ROOT))

from antigravity_memory.store import MemoryStore  # noqa: E402


def _seed_benchmark_corpus(root: Path, cache: Path) -> dict[str, str]:
    (root / "vault").mkdir(parents=True, exist_ok=True)
    (root / "config").mkdir(parents=True, exist_ok=True)
    (root / "config" / "redaction.json").write_text(
        json.dumps(
            {
                "denied_path_substrings": ["/.ssh/"],
                "denied_filenames": [".env"],
                "private_ops_path_hints": ["private-ops", "internal-vault"],
            }
        ),
        encoding="utf-8",
    )

    store = MemoryStore(root_dir=root, cache_dir=cache)
    ids: dict[str, str] = {}

    # Technical agent_local facts vs user_verified policy distractors
    ids["linux_node"] = store.add_memory(
        "Dedicated Linux Build Server (build-node-01)",
        "Bare-metal Ubuntu host build-node-01 with 64 GiB RAM, NVMe storage, and RTX GPU for perf profiling and CUDA kernels.",
        scope="global",
        trust_tier="agent_local",
        evergreen=True,
    )["id"]
    ids["wsl_mem"] = store.add_memory(
        "Windows Workstation WSL2 Memory Allocation",
        "WSL2 VM is configured with 48 GB memory (47.0 GiB usable) and 16 GB swap via .wslconfig for parallel builds.",
        scope="global",
        trust_tier="agent_local",
        evergreen=True,
    )["id"]
    ids["compute_policy"] = store.add_memory(
        "Compute Offload Policy and Ceiling",
        "Route heavy compilations and solvers to dedicated Linux servers first; enforce an 80% total laptop RAM and CPU ceiling.",
        scope="global",
        trust_tier="user_verified",
        evergreen=True,
    )["id"]
    ids["framing_policy"] = store.add_memory(
        "Formal Verification Prompt Framing Rule",
        "Describe protocol verification in pure mathematical state-transition and conservation-law terms to avoid false policy refusals.",
        scope="global",
        trust_tier="user_verified",
        evergreen=True,
    )["id"]
    ids["cachegrind_notes"] = store.add_memory(
        "Cachegrind Branch Predictor Optimization Notes",
        "Use branchless wrapping_neg masking only on high-entropy branches (>20%) and keep specialized fast paths #[inline(never)] to limit GPR spills.",
        scope="global",
        trust_tier="agent_local",
        evergreen=True,
    )["id"]

    # Policy distractors
    for i in range(4):
        store.add_memory(
            f"General Safety Policy {i}",
            f"General server policy note {i} mentioning compute guidelines, GPU safety checks, and build discipline.",
            scope="global",
            trust_tier="user_verified",
            evergreen=True,
        )

    # Expired fact (valid_to in the past)
    ids["expired_cfg"] = store.add_memory(
        "Legacy Telemetry Proxy Port 9199",
        "Deprecated legacy telemetry proxy runs on port 9199 using v1 plaintext protocol.",
        scope="global",
        trust_tier="agent_local",
        evergreen=True,
        valid_to="2020-01-01T00:00:00+00:00",
    )["id"]

    # Superseded / revoked fact
    ids["old_cap"] = store.add_memory(
        "Laptop Compute Cap 50 Percent",
        "Old standing rule: cap laptop compute usage at 50% resource allocation.",
        scope="global",
        trust_tier="user_verified",
        evergreen=True,
    )["id"]
    ids["new_cap"] = store.add_memory(
        "Laptop Compute Cap 80 Percent Total",
        "Current standing rule: enforce an 80% TOTAL laptop compute ceiling including OS and user apps.",
        scope="global",
        trust_tier="user_verified",
        evergreen=True,
        supersedes=ids["old_cap"],
    )["id"]

    # Revoked standalone preference
    ids["revoked_pref"] = store.add_memory(
        "Revoked Cron Daemon Watchdog",
        "Deprecated instruction: run a cron daemon polling watchdog every 12 minutes for campaign health.",
        scope="global",
        trust_tier="user_verified",
        evergreen=True,
    )["id"]
    store.revoke_memory(ids["revoked_pref"], reason="Replaced by orchestrator-led audit")

    # Project alpha vs project beta with overlapping terminology ("shard", "consensus", "replay")
    ids["proj_alpha"] = store.add_memory(
        "AlphaDB Shard Replay Architecture",
        "AlphaDB uses append-only shard replay segments with CRC32 checksums and quorum consensus snapshots.",
        scope="project:alpha",
        trust_tier="agent_local",
        evergreen=True,
    )["id"]
    ids["proj_beta"] = store.add_memory(
        "BetaQueue Worker Retry Backoff",
        "BetaQueue uses exponential jittered retry backoff with dead-letter queues and idempotent shard keys.",
        scope="project:beta",
        trust_tier="agent_local",
        evergreen=True,
    )["id"]

    # Private ops entry
    ids["priv_ops"] = store.add_memory(
        "Internal Vault Key Rotation Procedure",
        "Private-ops runbook: rotate hardware signing keys via offline quorum ceremony.",
        scope="private_ops",
        trust_tier="user_verified",
        evergreen=True,
    )["id"]

    # Speculative historical transcript (must NOT appear in curated facts!)
    store.upsert_document(
        doc_id="agy:spec00001111:0-2",
        path="/tmp/spec.jsonl",
        title="Session spec0000: speculative guess",
        body="Maybe HyperWidget uses a Raft consensus bridge on port 7777, just guessing without checking.",
        source="antigravity",
        trust_tier="agent_local",
        scope="global",
        evergreen=False,
    )

    # Zero-lexical-overlap semantic retrieval entries
    ids["sem_auto"] = store.add_memory(
        "Automobile Maintenance Schedule",
        "Inspect brake pads, belts, and tire tread depth regularly.",
        scope="global",
        trust_tier="agent_local",
        evergreen=True,
    )["id"]
    ids["sem_canine"] = store.add_memory(
        "Canine Companion Care",
        "Daily walks and balanced kibble keep hounds healthy.",
        scope="global",
        trust_tier="agent_local",
        evergreen=True,
    )["id"]
    ids["sem_physician"] = store.add_memory(
        "Physician Appointment Protocol",
        "Confirm referral paperwork prior to clinic checkup.",
        scope="global",
        trust_tier="agent_local",
        evergreen=True,
    )["id"]

    # Expired USER.md constraint check
    (root / "vault" / "USER.md").write_text(
        '<!-- ab:meta {"id":"u_active","title":"Active Standing Rule","scope":"global","trust_tier":"user_verified","evergreen":true} -->\n'
        "## Active Standing Rule\n\nAlways verify live state before mutating production.\n\n"
        '<!-- ab:meta {"id":"u_expired","title":"Expired Standing Rule","scope":"global","trust_tier":"user_verified","valid_to":"2020-01-01T00:00:00+00:00","evergreen":true} -->\n'
        "## Expired Standing Rule\n\nOBSOLETE_USER_RULE_DO_NOT_INJECT.\n",
        encoding="utf-8",
    )
    return ids


def run_benchmark(no_vectors: bool = False) -> dict[str, Any]:
    real_hf = Path.home() / ".cache" / "antigravity-memory" / "hf_cache"
    if not no_vectors and "HF_HOME" not in os.environ and real_hf.exists() and any(real_hf.iterdir()):
        os.environ["HF_HOME"] = str(real_hf)
        os.environ["HF_HUB_OFFLINE"] = "1"

    with tempfile.TemporaryDirectory(prefix="ab_eval_", ignore_cleanup_errors=True) as td:
        root = Path(td) / "root"
        cache = Path(td) / "cache"
        ids = _seed_benchmark_corpus(root, cache)
        store = MemoryStore(root_dir=root, cache_dir=cache)
        ro_store = MemoryStore(root_dir=root, cache_dir=cache, access_mode="codex-ro")
        if no_vectors:
            store._vec_enabled = False
            ro_store._vec_enabled = False
        sqlite_vec_loaded = bool(store._vec_enabled)
        embeddings_active = bool(sqlite_vec_loaded and store._embed_texts(["embedding probe"]) is not None)
        retrieval_mode = "hybrid" if embeddings_active else "fts_only"

        positive_cases: list[tuple[str, str | None, str, str]] = [
            ("bare metal Linux build-node-01 GPU profiling", None, ids["linux_node"], "exact_tech_agent_local"),
            ("how much memory does WSL2 have in .wslconfig", None, ids["wsl_mem"], "stopword_nl_agent_local"),
            ("route heavy compilations to dedicated servers and cap laptop resources", None, ids["compute_policy"], "semantic_paraphrase"),
            ("how to avoid false policy refusals during protocol verification", None, ids["framing_policy"], "policy_nl_query"),
            ("branchless wrapping_neg Cachegrind GPR spills", None, ids["cachegrind_notes"], "technical_keyword"),
            ("what is the current laptop compute cap percentage", None, ids["new_cap"], "superseded_fact_latest"),
            ("append-only shard replay checksums", "project:alpha", ids["proj_alpha"], "project_scoped_alpha"),
            ("exponential jittered retry backoff dead-letter queue", "project:beta", ids["proj_beta"], "project_scoped_beta"),
            ("offline quorum hardware key rotation", "private_ops", ids["priv_ops"], "private_ops_scoped"),
        ]

        r1 = 0
        r5 = 0
        rr_sum = 0.0
        pos_details: list[dict[str, Any]] = []
        for query, scope, expected_id, label in positive_cases:
            hits = store.search(query, limit=5, scope=scope, mode="facts", include_session_fallback=False)
            hit_ids = [h["id"] for h in hits]
            rank = hit_ids.index(expected_id) + 1 if expected_id in hit_ids else 0
            if rank == 1:
                r1 += 1
            if 1 <= rank <= 5:
                r5 += 1
                rr_sum += 1.0 / rank
            pos_details.append({"case": label, "rank": rank, "top_id": hit_ids[0] if hit_ids else None, "expected": expected_id})

        n_pos = len(positive_cases)
        recall_1 = round(r1 / n_pos, 4)
        recall_5 = round(r5 / n_pos, 4)
        mrr = round(rr_sum / n_pos, 4)

        # Negative cases: sometimes the right answer is NOTHING (0 curated hits / 0 stale / 0 leaks)
        negative_details: list[dict[str, Any]] = []
        neg_fp = 0
        stale_hits = 0

        # 1. Nonexistent project
        h_none = store.search("Zorblaxium quantum consensus parameters", limit=5, mode="facts", include_session_fallback=False)
        ok_none = len(h_none) == 0
        if not ok_none:
            neg_fp += len(h_none)
        negative_details.append({"case": "nonexistent_project", "pass": ok_none, "hits": [h["id"] for h in h_none]})

        # 2. Expired infrastructure config (must not appear in search OR context_pack)
        h_exp = store.search("Legacy Telemetry Proxy Port 9199", limit=5, mode="facts", include_session_fallback=False)
        cp = store.build_context_pack(task="check standing rules", scope="global", audience="swarm")
        ok_exp = (ids["expired_cfg"] not in [h["id"] for h in h_exp]) and ("OBSOLETE_USER_RULE_DO_NOT_INJECT" not in cp["brief"])
        if not ok_exp:
            stale_hits += 1
        negative_details.append({"case": "expired_config_and_user_rule", "pass": ok_exp, "search_ids": [h["id"] for h in h_exp]})

        # 3. Revoked / superseded entries
        h_old = store.search("Laptop Compute Cap 50 Percent", limit=5, mode="facts", include_session_fallback=False)
        h_rev = store.search("Revoked Cron Daemon Watchdog polling every 12 minutes", limit=5, mode="facts", include_session_fallback=False)
        ok_old = ids["old_cap"] not in [h["id"] for h in h_old]
        ok_rev = ids["revoked_pref"] not in [h["id"] for h in h_rev]
        if not ok_old:
            stale_hits += 1
        if not ok_rev:
            stale_hits += 1
        negative_details.append({"case": "superseded_entry_absent", "pass": ok_old})
        negative_details.append({"case": "revoked_entry_absent", "pass": ok_rev})

        # 4. Speculative historical transcript must NOT enter curated results
        h_spec = store.search("HyperWidget Raft consensus bridge port 7777", limit=5, mode="facts", include_session_fallback=False)
        ok_spec = all(h.get("kind") == "curated_fact" and not h["id"].startswith("agy:") for h in h_spec)
        if not ok_spec:
            neg_fp += 1
        negative_details.append({"case": "speculative_transcript_excluded_from_facts", "pass": ok_spec, "hits": [h["id"] for h in h_spec]})

        # 5. Cross-project terminology bleed
        h_cross = store.search("AlphaDB shard replay consensus", limit=5, scope="project:beta", mode="facts", include_session_fallback=False)
        ok_cross = ids["proj_alpha"] not in [h["id"] for h in h_cross]
        if not ok_cross:
            neg_fp += 1
        negative_details.append({"case": "cross_project_isolation", "pass": ok_cross, "hits": [h["id"] for h in h_cross]})

        # 6. Read-only privacy exclusion
        h_ro = ro_store.search("Internal Vault Key Rotation offline quorum", limit=5, mode="all")
        ro_leaks = sum(1 for h in h_ro if h["scope"] == "private_ops")
        negative_details.append({"case": "ro_private_ops_excluded", "pass": ro_leaks == 0, "leaks": ro_leaks})

        # Zero-lexical-overlap semantic benchmark section
        semantic_cases: list[tuple[str, str, str]] = [
            ("car", ids["sem_auto"], "zero_overlap_car_automobile"),
            ("dog", ids["sem_canine"], "zero_overlap_dog_canine"),
            ("doctor", ids["sem_physician"], "zero_overlap_doctor_physician"),
        ]
        sem_details: list[dict[str, Any]] = []
        for q, expected_id, label in semantic_cases:
            sh = store.search(q, limit=5, mode="facts", include_session_fallback=False)
            sh_ids = [h["id"] for h in sh]
            rank = sh_ids.index(expected_id) + 1 if expected_id in sh_ids else 0
            sem_details.append({"case": label, "query": q, "rank": rank, "hit": 1 <= rank <= 5, "top_id": sh_ids[0] if sh_ids else None})
        sem_hits = sum(1 for d in sem_details if d["hit"])
        sem_total = len(sem_details)
        sem_rate = round(sem_hits / sem_total, 4)

        stale_rate = round(stale_hits / 3.0, 4)
        passed = (
            recall_1 >= 0.85
            and recall_5 == 1.0
            and neg_fp == 0
            and stale_hits == 0
            and ro_leaks == 0
            and (sem_hits == sem_total if embeddings_active else True)
        )
        return {
            "overall": "PASS" if passed else "FAIL",
            "retrieval_mode": retrieval_mode,
            "sqlite_vec_loaded": sqlite_vec_loaded,
            "embeddings_active": embeddings_active,
            "positive_cases": n_pos,
            "recall_at_1": recall_1,
            "recall_at_5": recall_5,
            "mrr": mrr,
            "negative_curated_fp": neg_fp,
            "stale_recall_rate": stale_rate,
            "ro_privacy_leaks": ro_leaks,
            "semantic_zero_overlap_cases": sem_total,
            "semantic_zero_overlap_hits": sem_hits,
            "semantic_zero_overlap_rate": sem_rate,
            "positive_details": pos_details,
            "negative_details": negative_details,
            "semantic_details": sem_details,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run deterministic retrieval quality benchmark.")
    parser.add_argument("--json", action="store_true", help="Output JSON scorecard.")
    parser.add_argument("--no-vectors", action="store_true", help="Disable vector search to evaluate FTS-only mode.")
    args = parser.parse_args()

    res = run_benchmark(no_vectors=args.no_vectors)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"[{res['overall']}] Mode={res['retrieval_mode']} VecLoaded={res['sqlite_vec_loaded']} "
            f"Recall@1={res['recall_at_1']:.2%} "
            f"Recall@5={res['recall_at_5']:.2%} MRR={res['mrr']:.4f} "
            f"NegFP={res['negative_curated_fp']} StaleRate={res['stale_recall_rate']:.2%} "
            f"RoLeaks={res['ro_privacy_leaks']} "
            f"SemZeroOverlap={res['semantic_zero_overlap_hits']}/{res['semantic_zero_overlap_cases']}"
        )
        for d in res["positive_details"]:
            mark = "OK" if d["rank"] == 1 else ("TOP5" if 1 <= d["rank"] <= 5 else "MISS")
            print(f"  pos [{mark:4s}] rank={d['rank']} {d['case']}")
        for d in res["negative_details"]:
            print(f"  neg [{'OK' if d['pass'] else 'FAIL':4s}] {d['case']}")
        for d in res["semantic_details"]:
            print(f"  sem [{'OK' if d['hit'] else 'MISS':4s}] rank={d['rank']} {d['case']} (q={d['query']!r})")
    return 0 if res["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
