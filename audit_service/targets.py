"""Prüfstände: konfigurierte Branches + (Phase 3) vom Lizenzserver gemeldete Commits."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .config import Config
from .git_sync import Mirror

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


@dataclass(frozen=True)
class Target:
    ref: str
    commit: str | None
    error: str | None = None


def resolve_targets(cfg: Config, mirror: Mirror) -> tuple[list[Target], list[dict]]:
    """Liefert (Targets, abgelehnte Extra-Commits mit Grund)."""
    targets: list[Target] = []
    for ref in cfg.refs:
        sha = mirror.resolve(ref)
        targets.append(Target(ref, sha, None if sha else "Branch nicht gefunden"))

    rejected: list[dict] = []
    if cfg.extra_commits_file and cfg.extra_commits_file.exists():
        try:
            raw = json.loads(cfg.extra_commits_file.read_text())
            entries = raw.get("commits", []) if isinstance(raw, dict) else None
            if not isinstance(entries, list):
                raise ValueError("Erwartet {\"commits\": [...]}")
        except (ValueError, OSError) as exc:
            rejected.append({"commit": None, "reason": f"targets-Datei ungültig: {exc}"})
            entries = []
        seen: set[str] = {t.commit for t in targets if t.commit}
        accepted = 0
        for entry in entries:
            sha = entry if isinstance(entry, str) else None
            if sha is None or not _SHA_RE.match(sha):
                rejected.append({"commit": str(entry)[:80], "reason": "keine 40-stellige Hex-SHA"})
            elif sha in seen:
                continue
            elif accepted >= cfg.max_extra_commits:
                rejected.append({"commit": sha, "reason": f"Limit {cfg.max_extra_commits} erreicht"})
            elif not mirror.has_commit(sha):
                rejected.append({"commit": sha, "reason": "Commit im Repository nicht erreichbar"})
            else:
                targets.append(Target(f"commit:{sha}", sha))
                seen.add(sha)
                accepted += 1
    return targets, rejected
