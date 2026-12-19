"""Integrationstests mit echten Werkzeugen (pytest -m integration).

Binaries über Umgebungsvariablen: ZW_COMPOSER, ZW_NPM, ZW_YARN (Default: im PATH).
Lockfiles: ZW_PROJECT (Verzeichnis mit composer.json/.lock, package.json, package-lock.json, yarn.lock).
Belegt vor dem Rollout, dass jeder Audit nur mit Manifest + Lockfile (ohne vendor/ bzw.
node_modules/) ein gültiges Ergebnis liefert.
"""

import os
import shutil
from pathlib import Path

import pytest

from audit_service import checks

pytestmark = pytest.mark.integration

PROJECT = Path(os.environ.get("ZW_PROJECT", ""))


def _tool(name: str) -> str:
    binary = os.environ.get(f"ZW_{name.upper()}", name)
    if not shutil.which(binary):
        pytest.skip(f"{name} nicht verfügbar")
    return binary


@pytest.mark.parametrize("name", ["composer", "npm", "yarn"])
def test_real_audit_with_only_manifest_and_lockfile(name, tmp_path):
    if not PROJECT.is_dir():
        pytest.skip("ZW_PROJECT nicht gesetzt")
    spec = next(s for s in checks.SPECS if s.name == name)
    manifest = (PROJECT / spec.manifest).read_bytes()
    lockfile = (PROJECT / spec.lockfile).read_bytes()
    binary = _tool(name)
    assert checks.tool_version(binary, tmp_path)
    res = checks.execute(spec, binary, manifest, lockfile, 600, tmp_path)
    print(f"{name}: status={res.status} findings={len(res.findings)} error={res.error}")
    for f in res.findings[:10]:
        print(f"  {f['severity']:8} {f['dependency_group']:5} {f['package']}@{f['installed_version']} {f['advisory_id']}")
    assert res.status == checks.STATUS_OK, res.error
