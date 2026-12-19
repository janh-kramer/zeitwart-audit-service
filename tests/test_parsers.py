import json

import pytest

from audit_service import checks
from audit_service.checks import ParseError

from .conftest import COMPOSER_JSON, COMPOSER_LOCK, PACKAGE_JSON, PACKAGE_LOCK, fixture_text

CJ, CL = json.dumps(COMPOSER_JSON).encode(), json.dumps(COMPOSER_LOCK).encode()
PJ, PL = json.dumps(PACKAGE_JSON).encode(), json.dumps(PACKAGE_LOCK).encode()


def by_pkg(findings):
    return {f["package"]: f for f in findings}


def test_composer_findings_with_version_group_and_stable_id():
    f = by_pkg(checks.parse_composer(fixture_text("composer-audit.json"), CJ, CL))
    psr7 = f["guzzlehttp/psr7"]
    assert psr7["advisory_id"] == "PKSA-4cfh-7tqb-vdhv"
    assert psr7["aliases"] == ["CVE-2023-29197", "GHSA-wxmh-65f7-jcvw"]
    assert psr7["installed_version"] == "2.4.4"
    assert psr7["dependency_group"] == "prod"
    assert psr7["severity"] == "high"
    assert psr7["direct"] is True
    unit = f["phpunit/phpunit"]
    assert unit["dependency_group"] == "dev"
    assert unit["cve"] is None  # Advisory ohne CVE bleibt eindeutig über advisory_id
    assert unit["severity"] == "unknown"


def test_composer_clean_output_is_ok_with_zero_findings():
    assert checks.parse_composer(fixture_text("composer-audit-clean.json"), CJ, CL) == []


@pytest.mark.parametrize("stdout", ["", "PHP Fatal error", '{"abandoned": []}', '{"advisories": "x"}'])
def test_composer_invalid_output_is_parse_error(stdout):
    with pytest.raises(ParseError):
        checks.parse_composer(stdout, CJ, CL)


def test_npm_only_packages_with_own_advisories_and_groups_from_lockfile():
    f = by_pkg(checks.parse_npm(fixture_text("npm-audit.json"), PJ, PL))
    assert set(f) == {"axios", "follow-redirects", "esbuild"}  # vite nur indirekt (via esbuild)
    assert f["axios"]["advisory_id"] == "GHSA-wf5p-g6vw-rhxx"
    assert f["axios"]["aliases"] == ["npm:1097679"]
    assert f["axios"]["severity"] == "medium"
    assert f["axios"]["dependency_group"] == "prod" and f["axios"]["direct"] is True
    assert f["follow-redirects"]["direct"] is False
    assert f["esbuild"]["dependency_group"] == "dev"
    assert f["esbuild"]["installed_version"] == "0.18.20"


def test_npm_error_object_is_parse_error():
    with pytest.raises(ParseError, match="requires an existing lockfile"):
        checks.parse_npm(fixture_text("npm-audit-error.json"), PJ, PL)


def test_npm_lockfile_v1_rejected():
    with pytest.raises(ParseError, match="lockfileVersion"):
        checks.parse_npm(fixture_text("npm-audit.json"), PJ, b'{"lockfileVersion": 1, "dependencies": {}}')


def test_yarn_dedupes_and_requires_summary():
    findings = checks.parse_yarn(fixture_text("yarn-audit.ndjson"), PJ, b"")
    f = by_pkg(findings)
    assert len(findings) == 2
    assert f["axios"]["cve"] == "CVE-2023-45857" and f["axios"]["direct"] is True
    assert f["axios"]["fixed_in"] == ">=1.6.1"
    assert f["esbuild"]["dependency_group"] == "dev" and f["esbuild"]["direct"] is False

    truncated = "\n".join(fixture_text("yarn-audit.ndjson").splitlines()[:-1])
    with pytest.raises(ParseError, match="auditSummary"):
        checks.parse_yarn(truncated, PJ, b"")


def test_yarn_error_event_is_parse_error():
    with pytest.raises(ParseError, match="410"):
        checks.parse_yarn(fixture_text("yarn-audit-error.ndjson"), PJ, b"")


# ---------------------------------------------------------------- execute(): Exitcode vs. Ergebnis


def spec(name):
    return next(s for s in checks.SPECS if s.name == name)


def test_nonzero_exit_with_valid_json_is_ok(fake_tools, tmp_path):
    res = checks.execute(spec("composer"), fake_tools["tools"]["composer"], CJ, CL, 30, tmp_path)
    assert res.status == "ok" and len(res.findings) == 2


def test_zero_exit_with_garbage_is_error(fake_tools, tmp_path, monkeypatch):
    garbage = tmp_path / "garbage.txt"
    garbage.write_text("Deprecated: something\n")
    monkeypatch.setenv("FAKE_COMPOSER_OUTPUT", str(garbage))
    monkeypatch.setenv("FAKE_COMPOSER_EXIT", "0")
    monkeypatch.setenv("FAKE_COMPOSER_STDERR", "boom")
    res = checks.execute(spec("composer"), fake_tools["tools"]["composer"], CJ, CL, 30, tmp_path)
    assert res.status == "error" and res.findings == []
    assert "exit=0" in res.error and "boom" in res.error


def test_missing_binary_and_timeout_are_errors(fake_tools, tmp_path, monkeypatch):
    res = checks.execute(spec("npm"), str(tmp_path / "nope"), PJ, PL, 30, tmp_path)
    assert res.status == "error" and "nicht gefunden" in res.error
    monkeypatch.setenv("FAKE_NPM_SLEEP", "5")
    res = checks.execute(spec("npm"), fake_tools["tools"]["npm"], PJ, PL, 1, tmp_path)
    assert res.status == "error" and "Timeout" in res.error


def test_execute_provides_manifest_and_lockfile(fake_tools, tmp_path):
    checks.execute(spec("yarn"), fake_tools["tools"]["yarn"], PJ, b"lock", 30, tmp_path)
    line = fake_tools["log"].read_text().strip()
    assert line.endswith("cwd=package.json,yarn.lock")  # ohne node_modules
    assert "audit --json --groups dependencies devDependencies" in line


# ---------------------------------------------------------------- garantierte Obergrenzen


def test_overlong_key_field_fails_check_instead_of_truncating():
    data = json.loads(fixture_text("composer-audit.json"))
    long_name = "vendor/" + "x" * 220
    data["advisories"] = {long_name: data["advisories"]["guzzlehttp/psr7"]}
    with pytest.raises(ParseError, match="package länger als 214"):
        checks.enforce_limits(checks.parse_composer(json.dumps(data), CJ, CL))


def test_overlong_text_fields_are_clipped_or_dropped():
    f = checks.parse_composer(fixture_text("composer-audit.json"), CJ, CL)[0]
    f.update(title="t" * 900, url="https://x/" + "u" * 600, affected_range="r" * 300, cve="CVE-" + "9" * 40,
             aliases=["GHSA-ok", "a" * 101])
    out = checks.enforce_limits([f])[0]
    assert len(out["title"]) == 500 and out["title"].endswith("…")
    assert len(out["affected_range"]) == 190
    assert out["url"] is None and out["cve"] is None
    assert out["aliases"] == ["GHSA-ok"]


def test_execute_reports_limit_violation_as_error(fake_tools, tmp_path, monkeypatch):
    data = json.loads(fixture_text("composer-audit.json"))
    data["advisories"]["guzzlehttp/psr7"][0]["advisoryId"] = "P" * 101
    out = tmp_path / "long.json"
    out.write_text(json.dumps(data))
    monkeypatch.setenv("FAKE_COMPOSER_OUTPUT", str(out))
    res = checks.execute(spec("composer"), fake_tools["tools"]["composer"], CJ, CL, 30, tmp_path)
    assert res.status == "error" and "advisory_id länger als 100" in res.error
    assert len(res.error) <= checks.ERROR_LIMIT
