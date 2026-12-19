"""Ergebnis-Cache je (Werkzeug, Version, Prüfart, Lockfile-Hash, Manifest-Hash) mit TTL.

Nur erfolgreiche Prüfungen werden gecacht. Ein Treffer übernimmt das ursprüngliche
checked_at, damit ein alter Befund nie als neue Prüfung erscheint.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from .fsutil import atomic_write_json, iso, load_json, parse_iso


@dataclass(frozen=True)
class CacheKey:
    check: str
    tool_version: str
    check_kind: str
    lockfile_sha256: str
    manifest_sha256: str

    def digest(self) -> str:
        raw = json.dumps(self.__dict__, sort_keys=True).encode()
        return hashlib.sha256(raw).hexdigest()


class Cache:
    def __init__(self, directory: Path):
        self.directory = directory

    def _path(self, key: CacheKey) -> Path:
        return self.directory / f"{key.digest()}.json"

    def get(self, key: CacheKey, ttl_seconds: int, now: datetime) -> dict | None:
        entry = load_json(self._path(key))
        if not entry or entry.get("key") != key.__dict__:
            return None
        try:
            checked_at = parse_iso(entry["checked_at"])
        except (KeyError, ValueError):
            return None
        if now - checked_at > timedelta(seconds=ttl_seconds) or checked_at > now:
            return None
        return {"checked_at": entry["checked_at"], "findings": entry["findings"]}

    def put(self, key: CacheKey, checked_at: datetime, findings: list[dict]) -> None:
        atomic_write_json(
            self._path(key),
            {"key": key.__dict__, "checked_at": iso(checked_at), "findings": findings},
        )

    def prune(self, max_age_seconds: int, now: datetime) -> None:
        if not self.directory.exists():
            return
        for path in self.directory.glob("*.json"):
            entry = load_json(path) or {}
            try:
                old = now - parse_iso(entry["checked_at"]) > timedelta(seconds=max_age_seconds)
            except (KeyError, ValueError):
                old = True
            if old:
                path.unlink(missing_ok=True)
