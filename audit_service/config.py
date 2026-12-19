"""Konfiguration (TOML)."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
_KID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
CHECK_NAMES = ("composer", "npm", "yarn")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Config:
    repo_name: str
    repo_url: str
    refs: tuple[str, ...]
    state_dir: Path
    output: Path
    signing_key_file: Path
    kid: str
    ssh_key: Path | None = None
    audit_ttl_seconds: int = 3600
    timeout_seconds: int = 300
    git_timeout_seconds: int = 300
    disabled_checks: frozenset[str] = frozenset()
    tools: dict[str, str] = field(default_factory=lambda: {n: n for n in CHECK_NAMES})
    extra_commits_file: Path | None = None
    max_extra_commits: int = 50
    output_mode: int = 0o644

    @property
    def mirror_dir(self) -> Path:
        return self.state_dir / "mirror.git"

    @property
    def cache_dir(self) -> Path:
        return self.state_dir / "cache"

    @property
    def snapshots_dir(self) -> Path:
        return self.state_dir / "snapshots"

    @property
    def tool_home(self) -> Path:
        return self.state_dir / "tool-home"

    @property
    def sequence_file(self) -> Path:
        return self.state_dir / "sequence"


def load(path: Path) -> Config:
    with open(path, "rb") as fh:
        raw = tomllib.load(fh)
    return from_dict(raw)


def from_dict(raw: dict) -> Config:
    try:
        repo = raw["repository"]
        paths = raw["paths"]
        signing = raw["signing"]
    except KeyError as exc:
        raise ConfigError(f"Abschnitt fehlt: [{exc.args[0]}]") from None
    audit = raw.get("audit", {})
    targets = raw.get("targets", {})
    tools = {n: n for n in CHECK_NAMES} | dict(raw.get("tools", {}))

    refs = tuple(repo.get("refs", ()))
    if not refs:
        raise ConfigError("repository.refs darf nicht leer sein")
    for ref in refs:
        if not _REF_RE.match(ref) or ".." in ref:
            raise ConfigError(f"Ungültiger Ref-Name: {ref!r}")
    kid = signing.get("kid", "")
    if not _KID_RE.match(kid):
        raise ConfigError(f"Ungültige kid: {kid!r}")
    disabled = frozenset(audit.get("disabled_checks", ()))
    if unknown := disabled - set(CHECK_NAMES):
        raise ConfigError(f"Unbekannte Checks in disabled_checks: {sorted(unknown)}")

    def opt_path(value: str | None) -> Path | None:
        return Path(value) if value else None

    return Config(
        repo_name=repo["name"],
        repo_url=repo["url"],
        refs=refs,
        ssh_key=opt_path(repo.get("ssh_key")),
        state_dir=Path(paths["state_dir"]),
        output=Path(paths["output"]),
        output_mode=int(str(paths.get("output_mode", "644")), 8),
        signing_key_file=Path(signing["key_file"]),
        kid=kid,
        audit_ttl_seconds=int(audit.get("ttl_seconds", 3600)),
        timeout_seconds=int(audit.get("timeout_seconds", 300)),
        git_timeout_seconds=int(repo.get("timeout_seconds", 300)),
        disabled_checks=disabled,
        tools=tools,
        extra_commits_file=opt_path(targets.get("extra_commits_file")),
        max_extra_commits=int(targets.get("max_extra_commits", 50)),
    )
