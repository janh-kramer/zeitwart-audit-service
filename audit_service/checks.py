"""Audit-Adapter für composer, npm und yarn (v1).

Grundsatz: Ob eine Prüfung gelungen ist, entscheidet ausschließlich, ob das Werkzeug
parsebares, strukturell gültiges JSON geliefert hat – nicht der Exitcode. Alle drei
Werkzeuge beenden sich bei gefundenen Lücken mit Exitcode != 0.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

STATUS_OK = "ok"
STATUS_ERROR = "error"
STATUS_MISSING = "missing"
STATUS_UNSUPPORTED = "unsupported"

_SEVERITY = {
    "info": "info",
    "low": "low",
    "moderate": "medium",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
_GHSA_RE = re.compile(r"GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}", re.IGNORECASE)


class ParseError(Exception):
    pass


@dataclass(frozen=True)
class CheckSpec:
    name: str
    ecosystem: str
    manifest: str
    lockfile: str


SPECS: tuple[CheckSpec, ...] = (
    CheckSpec("composer", "composer", "composer.json", "composer.lock"),
    CheckSpec("npm", "npm", "package.json", "package-lock.json"),
    CheckSpec("yarn", "npm", "package.json", "yarn.lock"),
)


@dataclass
class ExecResult:
    status: str
    findings: list[dict]
    error: str | None = None


def severity(value: object) -> str:
    return _SEVERITY.get(str(value).lower(), "unknown") if value else "unknown"


def _ghsa(*candidates: object) -> str | None:
    for c in candidates:
        if isinstance(c, str) and (m := _GHSA_RE.search(c)):
            return "GHSA-" + m.group(0)[5:].lower()
    return None


def _load_json(text: str, what: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, TypeError) as exc:
        raise ParseError(f"{what}: kein gültiges JSON ({exc})") from None


def _finding(**kw: object) -> dict:
    base = {
        "aliases": [],
        "cve": None,
        "title": None,
        "url": None,
        "affected_range": None,
        "fixed_in": None,
        "direct": None,
        "installed_version": None,
    }
    base.update(kw)
    base["aliases"] = sorted(set(a for a in base["aliases"] if a and a != base["advisory_id"]))
    return base


# Garantierte Obergrenzen (Report-Protokoll, README). Schlüsselfelder werden nie
# gekürzt: Ist eines zu lang, gilt die Prüfung als fehlgeschlagen statt als sauber.
KEY_LIMITS = {"package": 214, "installed_version": 128, "advisory_id": 100}
TEXT_LIMITS = {"title": 500, "affected_range": 190, "fixed_in": 190}
URL_LIMIT = 500
CVE_LIMIT = 32
TOOL_VERSION_LIMIT = 64
ERROR_LIMIT = 2000


def clip(text: str | None, limit: int) -> str | None:
    return text if text is None or len(text) <= limit else text[: limit - 1] + "…"


def enforce_limits(findings: list[dict]) -> list[dict]:
    for f in findings:
        for field, limit in KEY_LIMITS.items():
            value = f.get(field)
            if value is not None and len(str(value)) > limit:
                raise ParseError(f"{field} länger als {limit} Zeichen: {str(value)[:60]}…")
        for field, limit in TEXT_LIMITS.items():
            f[field] = clip(f.get(field), limit)
        if f.get("url") and len(f["url"]) > URL_LIMIT:
            f["url"] = None
        if f.get("cve") and len(f["cve"]) > CVE_LIMIT:
            f["cve"] = None
        f["aliases"] = [a for a in f.get("aliases") or [] if len(a) <= KEY_LIMITS["advisory_id"]]
    return findings


def _sorted(findings: list[dict]) -> list[dict]:
    uniq = {(f["package"], f["installed_version"] or "", f["advisory_id"]): f for f in findings}
    return [uniq[k] for k in sorted(uniq)]


# --------------------------------------------------------------------------- composer


def parse_composer(stdout: str, manifest: bytes, lockfile: bytes) -> list[dict]:
    data = _load_json(stdout, "composer audit")
    if not isinstance(data, dict) or "advisories" not in data:
        raise ParseError("composer audit: Feld 'advisories' fehlt")
    advisories = data["advisories"]
    if advisories == []:  # PHP serialisiert leeres Array als Liste
        advisories = {}
    if not isinstance(advisories, dict):
        raise ParseError("composer audit: 'advisories' hat unerwarteten Typ")

    lock = _load_json(lockfile.decode(errors="replace"), "composer.lock")
    installed: dict[str, tuple[str | None, str]] = {}
    for section, group in (("packages-dev", "dev"), ("packages", "prod")):
        for pkg in (lock.get(section) or []) if isinstance(lock, dict) else []:
            installed[str(pkg.get("name", "")).lower()] = (pkg.get("version"), group)
    man = _load_json(manifest.decode(errors="replace"), "composer.json")
    direct = {k.lower() for sec in ("require", "require-dev") for k in (man.get(sec) or {})} if isinstance(man, dict) else set()

    findings: list[dict] = []
    for package, items in advisories.items():
        if isinstance(items, dict):
            items = list(items.values())
        if not isinstance(items, list):
            raise ParseError(f"composer audit: Advisories für {package} unlesbar")
        version, group = installed.get(package.lower(), (None, "unknown"))
        for adv in items:
            if not isinstance(adv, dict) or not adv.get("advisoryId"):
                raise ParseError(f"composer audit: Advisory ohne advisoryId für {package}")
            sources = [s.get("remoteId") for s in adv.get("sources") or [] if isinstance(s, dict)]
            findings.append(
                _finding(
                    ecosystem="composer",
                    lockfile="composer.lock",
                    package=package,
                    installed_version=version,
                    advisory_id=adv["advisoryId"],
                    aliases=[_ghsa(*sources, adv.get("link")), adv.get("cve")],
                    cve=adv.get("cve") or None,
                    title=adv.get("title"),
                    url=adv.get("link"),
                    severity=severity(adv.get("severity")),
                    affected_range=adv.get("affectedVersions"),
                    dependency_group=group,
                    direct=package.lower() in direct,
                )
            )
    return _sorted(findings)


# --------------------------------------------------------------------------- npm


def _npm_direct(manifest: bytes) -> set[str]:
    man = _load_json(manifest.decode(errors="replace"), "package.json")
    if not isinstance(man, dict):
        return set()
    return {
        k
        for sec in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
        for k in (man.get(sec) or {})
    }


def parse_npm(stdout: str, manifest: bytes, lockfile: bytes) -> list[dict]:
    data = _load_json(stdout, "npm audit")
    if not isinstance(data, dict):
        raise ParseError("npm audit: unerwartete Struktur")
    if "error" in data:
        err = data["error"]
        msg = err.get("summary") or err.get("code") if isinstance(err, dict) else err
        raise ParseError(f"npm audit: {msg}")
    if data.get("auditReportVersion") != 2 or not isinstance(data.get("vulnerabilities"), dict):
        raise ParseError("npm audit: auditReportVersion 2 mit 'vulnerabilities' erwartet")

    lock = _load_json(lockfile.decode(errors="replace"), "package-lock.json")
    packages = lock.get("packages") if isinstance(lock, dict) else None
    if not isinstance(packages, dict):
        raise ParseError("package-lock.json ohne 'packages' (lockfileVersion >= 2 erforderlich)")
    direct = _npm_direct(manifest)

    findings: list[dict] = []
    for name, vuln in data["vulnerabilities"].items():
        advisories = [v for v in vuln.get("via") or [] if isinstance(v, dict)]
        if not advisories:
            continue  # nur indirekt über ein anderes verwundbares Paket – das hat eigene Findings
        instances: dict[str | None, str] = {}
        for node in vuln.get("nodes") or []:
            meta = packages.get(node) or {}
            group = "dev" if meta.get("dev") is True else "prod"
            ver = meta.get("version")
            instances[ver] = "prod" if instances.get(ver) == "prod" else group
        if not instances:
            instances[None] = "unknown"
        for adv in advisories:
            ghsa = _ghsa(adv.get("url"))
            adv_id = ghsa or (f"npm:{adv['source']}" if adv.get("source") is not None else None)
            if not adv_id:
                raise ParseError(f"npm audit: Advisory ohne Kennung für {name}")
            for ver, group in instances.items():
                findings.append(
                    _finding(
                        ecosystem="npm",
                        lockfile="package-lock.json",
                        package=name,
                        installed_version=ver,
                        advisory_id=adv_id,
                        aliases=[f"npm:{adv['source']}" if adv.get("source") is not None else None],
                        title=adv.get("title"),
                        url=adv.get("url"),
                        severity=severity(adv.get("severity")),
                        affected_range=adv.get("range"),
                        dependency_group=group,
                        direct=name in direct,
                    )
                )
    return _sorted(findings)


# --------------------------------------------------------------------------- yarn v1


def parse_yarn(stdout: str, manifest: bytes, lockfile: bytes) -> list[dict]:
    """yarn audit --json liefert NDJSON; gültig nur mit abschließendem auditSummary."""
    findings: list[dict] = []
    summary = False
    for line in stdout.splitlines():
        if not line.strip():
            continue
        event = _load_json(line, "yarn audit")
        if not isinstance(event, dict):
            raise ParseError("yarn audit: unerwartete Zeile")
        kind = event.get("type")
        if kind == "error":
            raise ParseError(f"yarn audit: {event.get('data')}")
        if kind == "auditSummary":
            summary = True
        elif kind == "auditAdvisory":
            adv = (event.get("data") or {}).get("advisory") or {}
            if not adv.get("module_name"):
                raise ParseError("yarn audit: Advisory ohne module_name")
            ghsa = adv.get("github_advisory_id") or _ghsa(adv.get("url"))
            adv_id = ghsa or (f"npm:{adv['id']}" if adv.get("id") is not None else None)
            if not adv_id:
                raise ParseError(f"yarn audit: Advisory ohne Kennung für {adv['module_name']}")
            cves = [c for c in adv.get("cves") or [] if c]
            for f in adv.get("findings") or [{}]:
                paths = f.get("paths") or []
                findings.append(
                    _finding(
                        ecosystem="npm",
                        lockfile="yarn.lock",
                        package=adv["module_name"],
                        installed_version=f.get("version"),
                        advisory_id=adv_id,
                        aliases=[f"npm:{adv['id']}" if adv.get("id") is not None else None, *cves],
                        cve=cves[0] if cves else None,
                        title=adv.get("title"),
                        url=adv.get("url"),
                        severity=severity(adv.get("severity")),
                        affected_range=adv.get("vulnerable_versions"),
                        fixed_in=adv.get("patched_versions"),
                        dependency_group="dev" if f.get("dev") else "prod",
                        direct=any(">" not in p for p in paths) if paths else None,
                    )
                )
    if not summary:
        raise ParseError("yarn audit: auditSummary fehlt (Lauf unvollständig)")
    return _sorted(findings)


PARSERS = {"composer": parse_composer, "npm": parse_npm, "yarn": parse_yarn}


def command(spec: CheckSpec, binary: str) -> list[str]:
    if spec.name == "composer":
        return [binary, "audit", "--locked", "--format=json", "--no-plugins", "--no-scripts", "--no-interaction"]
    if spec.name == "npm":
        return [binary, "audit", "--json", "--package-lock-only"]
    return [binary, "audit", "--json", "--groups", "dependencies", "devDependencies"]


def tool_env(home: Path) -> dict[str, str]:
    env = os.environ.copy()
    env.update(
        COMPOSER_HOME=str(home / "composer"),
        COMPOSER_NO_INTERACTION="1",
        npm_config_cache=str(home / "npm-cache"),
        npm_config_update_notifier="false",
        npm_config_fund="false",
        YARN_CACHE_FOLDER=str(home / "yarn-cache"),
        NO_UPDATE_NOTIFIER="1",
    )
    return env


def tool_version(binary: str, home: Path) -> str | None:
    try:
        proc = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, timeout=60, env=tool_env(home)
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    m = re.search(r"\d+\.\d+\.\d+[0-9A-Za-z.+-]*", proc.stdout)
    version = m.group(0) if m else proc.stdout.strip()
    return version[:TOOL_VERSION_LIMIT] or None


def execute(spec: CheckSpec, binary: str, manifest: bytes, lockfile: bytes, timeout: int, home: Path) -> ExecResult:
    """Führt den Audit in einem leeren Temp-Verzeichnis mit Manifest + Lockfile aus."""
    with tempfile.TemporaryDirectory(prefix=f"zw-audit-{spec.name}-") as tmp:
        Path(tmp, spec.manifest).write_bytes(manifest)
        Path(tmp, spec.lockfile).write_bytes(lockfile)
        try:
            proc = subprocess.run(
                command(spec, binary), cwd=tmp, capture_output=True, text=True,
                timeout=timeout, env=tool_env(home),
            )
        except FileNotFoundError:
            return ExecResult(STATUS_ERROR, [], f"Werkzeug nicht gefunden: {binary}")
        except subprocess.TimeoutExpired:
            return ExecResult(STATUS_ERROR, [], f"Timeout nach {timeout}s")
    try:
        findings = enforce_limits(PARSERS[spec.name](proc.stdout, manifest, lockfile))
    except ParseError as exc:
        stderr = (proc.stderr or "").strip()[-1500:]
        return ExecResult(STATUS_ERROR, [], clip(f"{exc} (exit={proc.returncode}; stderr: {stderr})", ERROR_LIMIT))
    return ExecResult(STATUS_OK, findings)
