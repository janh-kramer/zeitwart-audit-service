from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from audit_service import config as config_mod
from audit_service.signing import keygen

FIXTURES = Path(__file__).parent / "fixtures"

COMPOSER_JSON = {"require": {"php": "^8.4", "guzzlehttp/psr7": "^2.0"}, "require-dev": {"phpunit/phpunit": "^11"}}
COMPOSER_LOCK = {
    "packages": [{"name": "guzzlehttp/psr7", "version": "2.4.4"}, {"name": "symfony/http-kernel", "version": "v7.1.0"}],
    "packages-dev": [{"name": "phpunit/phpunit", "version": "11.0.0"}],
}
PACKAGE_JSON = {"private": True, "dependencies": {"axios": "^1.6.0"}, "devDependencies": {"vite": "^5.0.0"}}
PACKAGE_LOCK = {
    "lockfileVersion": 3,
    "packages": {
        "": {"dependencies": {"axios": "^1.6.0"}, "devDependencies": {"vite": "^5.0.0"}},
        "node_modules/axios": {"version": "1.6.0"},
        "node_modules/follow-redirects": {"version": "1.15.5"},
        "node_modules/esbuild": {"version": "0.18.20", "dev": True},
        "node_modules/vite": {"version": "5.0.0", "dev": True},
    },
}
YARN_LOCK = '# yarn lockfile v1\n\naxios@^1.6.0:\n  version "1.6.0"\n'

FAKE_TOOL = """#!{python}
import os, sys
name = {name!r}
log = os.environ.get("FAKE_CALL_LOG")
if sys.argv[1:] == ["--version"]:
    v = os.environ.get("FAKE_" + name.upper() + "_VERSION", {version!r})
    if v == "none":
        sys.exit(127)
    print(v)
    sys.exit(0)
if log:
    with open(log, "a") as fh:
        fh.write(name + " " + " ".join(sys.argv[1:]) + " cwd=" + ",".join(sorted(os.listdir("."))) + "\\n")
if os.environ.get("FAKE_" + name.upper() + "_SLEEP"):
    import time; time.sleep(float(os.environ["FAKE_" + name.upper() + "_SLEEP"]))
out = os.environ.get("FAKE_" + name.upper() + "_OUTPUT")
if out:
    sys.stdout.write(open(out).read())
sys.stderr.write(os.environ.get("FAKE_" + name.upper() + "_STDERR", ""))
sys.exit(int(os.environ.get("FAKE_" + name.upper() + "_EXIT", "0")))
"""


def fixture_text(name: str) -> str:
    return (FIXTURES / name).read_text()


@pytest.fixture
def fake_tools(tmp_path, monkeypatch):
    """Fake-Binaries für composer/npm/yarn; Ausgabe/Exitcode über Umgebungsvariablen."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    versions = {"composer": "Composer version 2.8.4 2024-12-11", "npm": "10.9.2", "yarn": "1.22.22"}
    tools = {}
    for name, version in versions.items():
        path = bindir / f"fake-{name}"
        path.write_text(FAKE_TOOL.format(python=sys.executable, name=name, version=version))
        path.chmod(0o755)
        tools[name] = str(path)
    log = tmp_path / "calls.log"
    monkeypatch.setenv("FAKE_CALL_LOG", str(log))
    monkeypatch.setenv("FAKE_COMPOSER_OUTPUT", str(FIXTURES / "composer-audit.json"))
    monkeypatch.setenv("FAKE_COMPOSER_EXIT", "1")
    monkeypatch.setenv("FAKE_NPM_OUTPUT", str(FIXTURES / "npm-audit.json"))
    monkeypatch.setenv("FAKE_NPM_EXIT", "1")
    monkeypatch.setenv("FAKE_YARN_OUTPUT", str(FIXTURES / "yarn-audit.ndjson"))
    monkeypatch.setenv("FAKE_YARN_EXIT", "12")
    return {"tools": tools, "log": log}


def git(cwd: Path, *args: str) -> str:
    env = os.environ | {
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    }
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout.strip()


def write_project(path: Path, *, yarn: bool = True, composer_extra: dict | None = None) -> None:
    (path / "composer.json").write_text(json.dumps(COMPOSER_JSON | (composer_extra or {})))
    (path / "composer.lock").write_text(json.dumps(COMPOSER_LOCK))
    (path / "package.json").write_text(json.dumps(PACKAGE_JSON))
    (path / "package-lock.json").write_text(json.dumps(PACKAGE_LOCK))
    if yarn:
        (path / "yarn.lock").write_text(YARN_LOCK)
    elif (path / "yarn.lock").exists():
        (path / "yarn.lock").unlink()


@pytest.fixture
def origin(tmp_path):
    """Lokales Repo mit master, stage (= master) und dev (anderes composer.json, ohne yarn.lock)."""
    repo = tmp_path / "origin"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "master")
    write_project(repo)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "init")
    git(repo, "branch", "stage")
    git(repo, "checkout", "-q", "-b", "dev")
    write_project(repo, yarn=False, composer_extra={"description": "dev"})
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "dev")
    git(repo, "checkout", "-q", "master")
    return repo


@pytest.fixture
def make_config(tmp_path, origin, fake_tools):
    def factory(**overrides) -> config_mod.Config:
        state = tmp_path / "state"
        key = tmp_path / "keys" / "signing.key"
        if not key.exists():
            keygen(key)
        raw = {
            "repository": {"name": "janh-kramer/zeitwart", "url": str(origin), "refs": ["master", "stage", "dev"]},
            "paths": {"state_dir": str(state), "output": str(tmp_path / "www" / "dependency-report.json")},
            "signing": {"key_file": str(key), "kid": "test-1"},
            "audit": {"ttl_seconds": 3600, "timeout_seconds": 30},
            "tools": fake_tools["tools"],
        }
        for section, values in overrides.items():
            raw.setdefault(section, {}).update(values)
        return config_mod.from_dict(raw)

    return factory
