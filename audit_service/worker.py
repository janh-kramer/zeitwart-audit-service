"""Worker: prüft alle Targets für eine Prüfart und schreibt ein Zwischenergebnis.

Jede Prüfart hat ihre eigene Snapshot-Datei (snapshots/<kind>.json); zusammengeführt,
signiert und veröffentlicht wird ausschließlich durch publish.py.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Callable

from . import checks
from .cache import Cache, CacheKey
from .config import Config
from .fsutil import atomic_write_json, file_lock, iso, load_json, utcnow
from .git_sync import GitError, Mirror
from .targets import resolve_targets

KINDS = ("audit",)  # Phase 2: "outdated", "weekly"


def _sha256(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def run(cfg: Config, kind: str = "audit", clock: Callable[[], datetime] = utcnow) -> dict:
    if kind not in KINDS:
        raise ValueError(f"Prüfart nicht unterstützt: {kind}")
    snapshot_path = cfg.snapshots_dir / f"{kind}.json"
    with file_lock(cfg.state_dir / f"run-{kind}.lock"):
        started = clock()
        mirror = Mirror(cfg.mirror_dir, cfg.repo_url, cfg.ssh_key, cfg.git_timeout_seconds)
        try:
            mirror.sync()
        except GitError as exc:
            # Letzte Ergebnisse behalten (mit ihrem alten checked_at), Lauf als Fehler markieren.
            snapshot = load_json(snapshot_path) or {"kind": kind, "refs": [], "rejected_targets": []}
            snapshot["run"] = {
                "started_at": iso(started), "finished_at": iso(clock()),
                "status": "error", "error": checks.clip(f"git: {exc}", checks.ERROR_LIMIT),
            }
            atomic_write_json(snapshot_path, snapshot)
            return snapshot

        targets, rejected = resolve_targets(cfg, mirror)
        cache = Cache(cfg.cache_dir)
        versions: dict[str, str | None] = {}
        memo: dict[str, dict] = {}
        refs_out = []
        for target in targets:
            if target.commit is None:
                refs_out.append({"ref": target.ref, "commit": None, "error": target.error, "checks": []})
                continue
            refs_out.append({
                "ref": target.ref,
                "commit": target.commit,
                "error": None,
                "checks": [
                    _check(cfg, kind, spec, mirror, target.commit, cache, versions, memo, clock)
                    for spec in checks.SPECS
                ],
            })

        snapshot = {
            "kind": kind,
            "run": {"started_at": iso(started), "finished_at": iso(clock()), "status": "ok", "error": None},
            "refs": refs_out,
            "rejected_targets": rejected,
        }
        atomic_write_json(snapshot_path, snapshot)
        cache.prune(max(cfg.audit_ttl_seconds * 24, 86400), clock())
        return snapshot


def _check(cfg, kind, spec, mirror, commit, cache, versions, memo, clock) -> dict:
    manifest = mirror.read_file(commit, spec.manifest)
    lockfile = mirror.read_file(commit, spec.lockfile)
    result = {
        "check": spec.name,
        "ecosystem": spec.ecosystem,
        "manifest": spec.manifest,
        "lockfile": spec.lockfile,
        "manifest_sha256": _sha256(manifest),
        "lockfile_sha256": _sha256(lockfile),
        "check_kind": kind,
        "tool": spec.name,
        "tool_version": None,
        "status": None,
        "checked_at": iso(clock()),
        "error": None,
        "findings": [],
    }
    if manifest is None or lockfile is None:
        missing = [n for n, c in ((spec.manifest, manifest), (spec.lockfile, lockfile)) if c is None]
        return result | {"status": checks.STATUS_MISSING, "error": f"Nicht im Commit: {', '.join(missing)}"}
    if spec.name in cfg.disabled_checks:
        return result | {"status": checks.STATUS_UNSUPPORTED, "error": "In der Konfiguration deaktiviert"}

    binary = cfg.tools[spec.name]
    if spec.name not in versions:
        versions[spec.name] = checks.tool_version(binary, cfg.tool_home)
    version = versions[spec.name]
    if version is None:
        return result | {"status": checks.STATUS_ERROR, "error": f"Werkzeug nicht verfügbar: {binary}"}
    result["tool_version"] = version

    key = CacheKey(spec.name, version, kind, result["lockfile_sha256"], result["manifest_sha256"])
    digest = key.digest()
    if digest in memo:  # identische Eingaben in diesem Lauf (z. B. stage == master)
        return result | memo[digest]
    now = clock()
    if hit := cache.get(key, cfg.audit_ttl_seconds, now):
        outcome = {"status": checks.STATUS_OK, "checked_at": hit["checked_at"], "findings": hit["findings"], "error": None}
    else:
        ex = checks.execute(spec, binary, manifest, lockfile, cfg.timeout_seconds, cfg.tool_home)
        outcome = {"status": ex.status, "checked_at": iso(now), "findings": ex.findings, "error": ex.error}
        if ex.status == checks.STATUS_OK:
            cache.put(key, now, ex.findings)
    memo[digest] = outcome
    return result | outcome

