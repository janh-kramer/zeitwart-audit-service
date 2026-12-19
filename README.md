# zeitwart-audit-service

Ein eigenständiger Dependency-Monitor für Zeitwart. Er holt das Repo über einen Read-only-Deploy-Key und prüft für jeden konfigurierten Branch die Abhängigkeiten mit `composer audit`, `npm audit` und `yarn audit` (v1). Aus den Ergebnissen erzeugt er einen **Ed25519-signierten JSON-Report**, den der Lizenzserver per HTTPS abholt. Updates werden nie installiert.

Leitprinzip: **Eine fehlgeschlagene oder fehlende Prüfung erscheint nie als „sauber“.** Jede Prüfung trägt ihren eigenen Status und ihren eigenen Zeitstempel.

## Ablauf

```
git fetch (bare mirror)  →  je Ref: Manifest + Lockfile aus demselben Commit (git cat-file, kein Checkout)
                         →  Audit im leeren Temp-Verzeichnis (ohne vendor/ und node_modules/)
                         →  snapshots/audit.json            (Worker, flock je Prüfart)
                         →  dependency-report.json          (Publisher, einziger Writer, flock, atomar)
```

- **Erfolgskriterium** ist nur parsebares, strukturell gültiges JSON und **nicht** der Exitcode. Composer endet z. B. auch ohne Lücken mit 1, wenn Pakete abandoned sind.
- **Cache-Schlüssel**: Werkzeug, Werkzeugversion, Prüfart, sha256(Lockfile) und sha256(Manifest). TTL 1 h. Gecacht werden nur erfolgreiche Prüfungen. Ein Cache-Treffer behält sein ursprüngliches `checked_at`.
- Refs mit identischen Eingaben (z. B. stage == master) werden pro Lauf nur einmal geprüft.
- Schlägt `git fetch` fehl, bleiben die letzten Ergebnisse mit ihrem alten `checked_at` erhalten, und `runs.audit.status` wird `error`.

## CLI

```sh
python -m audit_service --config /etc/zeitwart-audit/config.toml keygen     # privaten Schlüssel anlegen, Public Key ausgeben
python -m audit_service --config ... run [--kind=audit] [--no-publish]       # prüfen + veröffentlichen
python -m audit_service --config ... publish                                 # nur neu signieren und veröffentlichen
python -m audit_service verify --public-keys "kid:base64" dependency-report.json
```

## Report-Protokoll (Vertrag mit dem Lizenzserver)

Die Datei ist ein Envelope:

```json
{"kid": "audit-2026-12", "alg": "Ed25519", "payload_b64": "…", "sig_b64": "…"}
```

Die Signatur gilt für die **exakten Bytes** von `base64decode(payload_b64)`. Der Empfänger:

1. begrenzt die Antwortgröße, bevor er sie parst,
2. prüft `alg == "Ed25519"`, kennt die `kid` und verifiziert die Signatur. Erst danach parst er den Payload als JSON,
3. prüft `schema_version == 1` und `repository` gegen die Konfiguration,
4. lehnt den Report ab, wenn `generated_at` über die Uhrzeit-Toleranz hinaus in der Zukunft liegt oder `sequence` nicht größer als die zuletzt akzeptierte ist (Replay),
5. behält bei jedem Fehler den letzten gültigen Report und bewertet den Fehler separat.

Payload (`schema_version` 1):

```jsonc
{
  "schema_version": 1,
  "repository": "janh-kramer/zeitwart",
  "generated_at": "2026-12-18T20:48:01Z",      // Zeitpunkt der Veröffentlichung, NICHT der Prüfung
  "sequence": 42,                               // streng monoton
  "monitor_version": "0.1.0",
  "runs": {"audit": {"status": "ok|error", "error": null, "started_at": "…", "finished_at": "…"}},
  "refs": [{
    "ref": "master",                            // oder "commit:<sha>" (Phase 3)
    "commit": "81a8111…",                       // null, wenn der Branch fehlt (dann "error" gesetzt)
    "error": null,
    "checks": [{
      "check": "composer|npm|yarn", "ecosystem": "composer|npm",
      "manifest": "composer.json", "lockfile": "composer.lock",
      "manifest_sha256": "…", "lockfile_sha256": "…",
      "commit": "81a8111…", "check_kind": "audit",
      "tool": "composer", "tool_version": "2.11.4",
      "status": "ok|error|missing|unsupported",
      "checked_at": "2026-12-18T20:47:54Z",     // echte Ausführung (bei Cache-Treffer: die ursprüngliche)
      "error": null,
      "findings": [{
        "ecosystem": "npm", "lockfile": "package-lock.json",
        "package": "axios", "installed_version": "1.6.0",
        "advisory_id": "GHSA-…",                // stabil; Composer: PKSA-…, npm/yarn: GHSA oder npm:<id>
        "aliases": ["CVE-…", "npm:…"], "cve": null,
        "severity": "info|low|medium|high|critical|unknown",
        "affected_range": "…", "fixed_in": null,
        "dependency_group": "prod|dev|unknown",  // Abhängigkeitsgruppe, NICHT „im Browser-Bundle“
        "direct": true, "title": "…", "url": "…"
      }]
    }]
  }],
  "rejected_targets": [{"commit": "…", "reason": "…"}]
}
```

**Regeln für den Lizenzserver:**
- Stabiler Finding-Schlüssel: `ref + ecosystem + lockfile + package + installed_version + advisory_id`. Eine CVE ist optional.
- **Als behoben gilt ein Finding nur**, wenn ein späterer Check mit `status=ok` für dieselbe Kombination aus Ref, Ökosystem und Lockfile den Schlüssel nicht mehr enthält. Bei `error`, `missing`, `unsupported` oder fehlendem Check bleibt der Zustand unbekannt.
- Die Frische einer Prüfung ergibt sich aus `checked_at` pro Check, nicht aus `generated_at`.

## Tests

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/python -m pytest                    # Unit-Tests mit Fake-Werkzeugen und lokalem Git-Repo
ZW_PROJECT=/pfad/mit/lockfiles ZW_COMPOSER=… ZW_NPM=… ZW_YARN=… .venv/bin/python -m pytest -m integration -s
```

Der Integrationstest belegt mit echten Werkzeugen, dass jeder Audit allein mit Manifest + Lockfile funktioniert. Verifiziert am 2026-12-18 mit Composer 2.11.4, npm 10.9.9 und Yarn 1.22.22 (Docker):
- Zeitwart-master: alle drei `ok`, 0 Befunde.
- Positivkontrolle mit axios 1.6.0 und guzzlehttp/psr7 2.4.4: npm und yarn finden je 33 Lücken, Composer findet die psr7-Advisories.

Installation auf dem Server: siehe [INSTALL.md](INSTALL.md).
