"""Publisher: einziger Writer des öffentlichen Reports (flock + atomarer Austausch)."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Callable

from . import __version__
from .config import Config
from .fsutil import atomic_write_bytes, file_lock, iso, load_json, utcnow
from .signing import envelope, load_signing_key
from .worker import KINDS

SCHEMA_VERSION = 1


def _next_sequence(cfg: Config) -> int:
    try:
        current = int(cfg.sequence_file.read_text().strip())
    except FileNotFoundError:
        current = 0
    nxt = current + 1
    atomic_write_bytes(cfg.sequence_file, f"{nxt}\n".encode(), 0o600)
    return nxt


def build_payload(cfg: Config, sequence: int, now: datetime) -> dict:
    runs: dict[str, dict] = {}
    refs: dict[str, dict] = {}
    rejected: list[dict] = []
    for kind in KINDS:
        snap = load_json(cfg.snapshots_dir / f"{kind}.json")
        if not snap:
            continue
        runs[kind] = snap.get("run")
        rejected += snap.get("rejected_targets") or []
        for ref in snap.get("refs") or []:
            entry = refs.setdefault(ref["ref"], {"ref": ref["ref"], "commit": ref["commit"], "error": ref.get("error"), "checks": []})
            for check in ref.get("checks") or []:
                ident = (check["check_kind"], check["lockfile"])
                if any((c["check_kind"], c["lockfile"]) == ident for c in entry["checks"]):
                    # Protokoll: höchstens ein Check je ref + check_kind + lockfile.
                    raise ValueError(f"Doppelter Check {ident} für {ref['ref']}")
                entry["checks"].append(check | {"commit": ref["commit"]})
    return {
        "schema_version": SCHEMA_VERSION,
        "repository": cfg.repo_name,
        "generated_at": iso(now),
        "sequence": sequence,
        "monitor_version": __version__,
        "runs": runs,
        "refs": [refs[k] for k in sorted(refs)],
        "rejected_targets": rejected,
    }


def publish(cfg: Config, clock: Callable[[], datetime] = utcnow) -> dict:
    key = load_signing_key(cfg.signing_key_file)
    with file_lock(cfg.state_dir / "publish.lock"):
        sequence = _next_sequence(cfg)
        payload = build_payload(cfg, sequence, clock())
        payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        atomic_write_bytes(cfg.output, envelope(payload_bytes, key, cfg.kid), cfg.output_mode)
    return payload
