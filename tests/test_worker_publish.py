import json
import threading
from datetime import datetime, timedelta, timezone

import pytest

from audit_service import publish as publish_mod
from audit_service import worker
from audit_service.signing import SignatureError, load_signing_key, parse_public_keys, public_key_b64, verify_envelope

from .conftest import git


class Clock:
    def __init__(self, start=datetime(2026, 12, 18, 10, 0, tzinfo=timezone.utc)):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


def checks_of(snapshot, ref):
    entry = next(r for r in snapshot["refs"] if r["ref"] == ref)
    return {c["check"]: c for c in entry["checks"]}


def calls(fake_tools):
    log = fake_tools["log"]
    return log.read_text().splitlines() if log.exists() else []


def test_run_checks_each_ref_and_lockfile(make_config, fake_tools):
    cfg = make_config()
    snap = worker.run(cfg, clock=Clock())
    assert snap["run"]["status"] == "ok"
    assert [r["ref"] for r in snap["refs"]] == ["master", "stage", "dev"]
    master = checks_of(snap, "master")
    assert {c: v["status"] for c, v in master.items()} == {"composer": "ok", "npm": "ok", "yarn": "ok"}
    assert master["composer"]["tool_version"] == "2.8.4"
    assert len(master["composer"]["findings"]) == 2
    dev = checks_of(snap, "dev")
    assert dev["yarn"]["status"] == "missing" and dev["yarn"]["findings"] == []
    # master == stage → nur einmal ausgeführt; dev hat anderes composer.json → eigener composer-Lauf
    names = [c.split()[0] for c in calls(fake_tools)]
    assert names.count("composer") == 2 and names.count("npm") == 1 and names.count("yarn") == 1


def test_cache_keeps_original_checked_at_until_ttl(make_config, fake_tools):
    cfg = make_config()
    clock = Clock()
    first = worker.run(cfg, clock=clock)
    clock.advance(minutes=30)
    second = worker.run(cfg, clock=clock)
    assert len(calls(fake_tools)) == 4  # keine neuen Aufrufe
    assert checks_of(second, "master")["npm"]["checked_at"] == checks_of(first, "master")["npm"]["checked_at"]
    clock.advance(minutes=31)
    third = worker.run(cfg, clock=clock)
    assert len(calls(fake_tools)) == 8
    assert checks_of(third, "master")["npm"]["checked_at"] == "2026-12-18T11:01:00Z"


def test_cache_key_includes_tool_version(make_config, fake_tools, monkeypatch):
    cfg = make_config()
    worker.run(cfg, clock=Clock())
    monkeypatch.setenv("FAKE_NPM_VERSION", "11.0.0")
    worker.run(cfg, clock=Clock())
    assert [c.split()[0] for c in calls(fake_tools)].count("npm") == 2


def test_errors_are_not_cached_and_unsupported_is_explicit(make_config, fake_tools, monkeypatch, tmp_path):
    cfg = make_config(audit={"disabled_checks": ["yarn"]})
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    monkeypatch.setenv("FAKE_NPM_OUTPUT", str(bad))
    clock = Clock()
    snap = worker.run(cfg, clock=clock)
    master = checks_of(snap, "master")
    assert master["npm"]["status"] == "error" and master["npm"]["findings"] == []
    assert master["yarn"]["status"] == "unsupported"
    worker.run(cfg, clock=clock)
    assert [c.split()[0] for c in calls(fake_tools)].count("npm") == 2  # Fehler wird erneut versucht


def test_missing_tool_is_error(make_config, monkeypatch):
    monkeypatch.setenv("FAKE_COMPOSER_VERSION", "none")
    snap = worker.run(make_config(), clock=Clock())
    assert checks_of(snap, "master")["composer"]["status"] == "error"


def test_unknown_branch_reported(make_config):
    snap = worker.run(make_config(repository={"refs": ["master", "gone"]}), clock=Clock())
    gone = next(r for r in snap["refs"] if r["ref"] == "gone")
    assert gone["commit"] is None and gone["error"] == "Branch nicht gefunden" and gone["checks"] == []


def test_fetch_failure_keeps_previous_checks_with_old_timestamp(make_config, origin, tmp_path):
    cfg = make_config()
    clock = Clock()
    first = worker.run(cfg, clock=clock)
    origin.rename(tmp_path / "origin-moved")
    clock.advance(hours=2)
    snap = worker.run(cfg, clock=clock)
    assert snap["run"]["status"] == "error" and snap["run"]["error"].startswith("git:")
    assert checks_of(snap, "master")["npm"]["checked_at"] == checks_of(first, "master")["npm"]["checked_at"]


def test_new_commit_on_branch_is_picked_up(make_config, origin):
    cfg = make_config()
    first = worker.run(cfg, clock=Clock())
    (origin / "README").write_text("x")
    git(origin, "add", "-A")
    git(origin, "commit", "-q", "-m", "readme")
    second = worker.run(cfg, clock=Clock())
    m1 = next(r for r in first["refs"] if r["ref"] == "master")["commit"]
    m2 = next(r for r in second["refs"] if r["ref"] == "master")["commit"]
    assert m1 != m2


def test_extra_commits_validated(make_config, origin, tmp_path):
    dev_sha = git(origin, "rev-parse", "dev")
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps({"commits": [dev_sha, "f" * 40, "nope", dev_sha.upper()]}))
    cfg = make_config(targets={"extra_commits_file": str(targets), "max_extra_commits": 5})
    snap = worker.run(cfg, clock=Clock())
    refs = [r["ref"] for r in snap["refs"]]
    assert f"commit:{dev_sha}" not in refs  # schon als Branch dev geprüft
    reasons = {r["commit"]: r["reason"] for r in snap["rejected_targets"]}
    assert reasons["f" * 40] == "Commit im Repository nicht erreichbar"
    assert reasons["nope"] == "keine 40-stellige Hex-SHA"
    assert reasons[dev_sha.upper()] == "keine 40-stellige Hex-SHA"


def test_extra_commit_limit(make_config, origin, tmp_path):
    git(origin, "checkout", "-q", "-b", "other")
    (origin / "x").write_text("1")
    git(origin, "add", "-A")
    git(origin, "commit", "-q", "-m", "x")
    sha = git(origin, "rev-parse", "HEAD")
    git(origin, "checkout", "-q", "master")
    targets = tmp_path / "targets.json"
    targets.write_text(json.dumps({"commits": [sha]}))
    snap = worker.run(make_config(targets={"extra_commits_file": str(targets), "max_extra_commits": 0}), clock=Clock())
    assert snap["rejected_targets"] == [{"commit": sha, "reason": "Limit 0 erreicht"}]


# ---------------------------------------------------------------- publish


def keys_for(cfg):
    return parse_public_keys(f"{cfg.kid}:{public_key_b64(load_signing_key(cfg.signing_key_file))}")


def test_publish_signed_report_with_increasing_sequence(make_config):
    cfg = make_config()
    worker.run(cfg, clock=Clock())
    publish_mod.publish(cfg, clock=Clock())
    payload = json.loads(verify_envelope(cfg.output.read_bytes(), keys_for(cfg)))
    assert payload["schema_version"] == 1 and payload["repository"] == "janh-kramer/zeitwart"
    assert payload["sequence"] == 1
    assert payload["runs"]["audit"]["status"] == "ok"
    master = next(r for r in payload["refs"] if r["ref"] == "master")
    assert all(c["commit"] == master["commit"] for c in master["checks"])
    publish_mod.publish(cfg, clock=Clock())
    assert json.loads(verify_envelope(cfg.output.read_bytes(), keys_for(cfg)))["sequence"] == 2
    assert not list(cfg.output.parent.glob(".*.tmp"))


def test_publish_without_snapshots_still_documents_liveness(make_config):
    cfg = make_config()
    publish_mod.publish(cfg, clock=Clock())
    payload = json.loads(verify_envelope(cfg.output.read_bytes(), keys_for(cfg)))
    assert payload["refs"] == [] and payload["runs"] == {}


def test_tampered_or_foreign_report_rejected(make_config, tmp_path):
    cfg = make_config()
    publish_mod.publish(cfg, clock=Clock())
    env = json.loads(cfg.output.read_bytes())
    import base64

    payload = json.loads(base64.b64decode(env["payload_b64"]))
    payload["refs"] = [{"ref": "master", "checks": []}]
    env["payload_b64"] = base64.b64encode(json.dumps(payload).encode()).decode()
    with pytest.raises(SignatureError, match="Signatur ungültig"):
        verify_envelope(json.dumps(env).encode(), keys_for(cfg))
    other = tmp_path / "other.key"
    from audit_service.signing import keygen

    pub = keygen(other)
    with pytest.raises(SignatureError, match="Signatur ungültig"):
        verify_envelope(cfg.output.read_bytes(), parse_public_keys(f"{cfg.kid}:{pub}"))
    with pytest.raises(SignatureError, match="Unbekannte kid"):
        verify_envelope(cfg.output.read_bytes(), parse_public_keys(f"other:{pub}"))


def test_concurrent_publishers_do_not_lose_sequences(make_config):
    cfg = make_config()
    worker.run(cfg, clock=Clock())
    threads = [threading.Thread(target=publish_mod.publish, args=(cfg,)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert int(cfg.sequence_file.read_text()) == 8
    assert json.loads(verify_envelope(cfg.output.read_bytes(), keys_for(cfg)))["sequence"] == 8


def test_keygen_refuses_overwrite(make_config):
    from audit_service.signing import keygen

    cfg = make_config()
    with pytest.raises(FileExistsError):
        keygen(cfg.signing_key_file)
    assert oct(cfg.signing_key_file.stat().st_mode & 0o777) == "0o600"


def test_publish_rejects_duplicate_check_per_ref_kind_and_lockfile(make_config):
    cfg = make_config()
    snap = worker.run(cfg, clock=Clock())
    master = next(r for r in snap["refs"] if r["ref"] == "master")
    master["checks"].append(dict(master["checks"][0]))
    from audit_service.fsutil import atomic_write_json

    atomic_write_json(cfg.snapshots_dir / "audit.json", snap)
    with pytest.raises(ValueError, match="Doppelter Check"):
        publish_mod.publish(cfg, clock=Clock())
    assert not cfg.output.exists()


def test_report_respects_guaranteed_limits(make_config):
    cfg = make_config()
    worker.run(cfg, clock=Clock())
    payload = publish_mod.publish(cfg, clock=Clock())
    for ref in payload["refs"]:
        assert len(ref["ref"]) <= 200
        for c in ref["checks"]:
            assert c["lockfile"] in {"composer.lock", "package-lock.json", "yarn.lock"}
            assert c["check_kind"] == "audit"
            assert c["tool_version"] is None or len(c["tool_version"]) <= 64
