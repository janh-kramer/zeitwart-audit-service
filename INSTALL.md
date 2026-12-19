# Installation auf dem Stage-Server

Voraussetzungen: Python ≥ 3.11, git, Composer 2.x (≥ 2.4), Node 22 + npm, Yarn 1 (`npm i -g yarn@1`), nginx mit TLS.

```sh
# 1. Dienst-User und Verzeichnisse
sudo useradd --system --home /var/lib/zeitwart-audit --shell /usr/sbin/nologin zeitwart-audit
sudo install -d -o zeitwart-audit -g zeitwart-audit -m 0750 /var/lib/zeitwart-audit
sudo install -d -o zeitwart-audit -g www-data      -m 0750 /var/www/zeitwart-audit
sudo install -d -o root -g zeitwart-audit -m 0750 /etc/zeitwart-audit

# 2. Code
sudo git clone <dieses Repo> /opt/zeitwart-audit
sudo python3 -m venv /opt/zeitwart-audit/.venv
sudo /opt/zeitwart-audit/.venv/bin/pip install /opt/zeitwart-audit

# 3. Read-only Deploy-Key (GitHub → janh-kramer/zeitwart → Settings → Deploy keys, "Allow write access" AUS)
sudo ssh-keygen -t ed25519 -N '' -C zeitwart-audit -f /etc/zeitwart-audit/deploy_key
sudo chown root:zeitwart-audit /etc/zeitwart-audit/deploy_key && sudo chmod 0640 /etc/zeitwart-audit/deploy_key
sudo install -d -o zeitwart-audit -g zeitwart-audit -m 0700 /var/lib/zeitwart-audit/.ssh
ssh-keyscan github.com | sudo -u zeitwart-audit tee -a /var/lib/zeitwart-audit/.ssh/known_hosts

# 4. Konfiguration
sudo cp /opt/zeitwart-audit/config.example.toml /etc/zeitwart-audit/config.toml   # anpassen

# 5. Signaturschlüssel. Die ausgegebene Zeile "kid:base64" kommt in die .env des Lizenzservers
#    als DEPENDENCY_MONITOR_PUBLIC_KEYS
sudo /opt/zeitwart-audit/.venv/bin/python -m audit_service --config /etc/zeitwart-audit/config.toml keygen
sudo chown root:zeitwart-audit /etc/zeitwart-audit/signing.key && sudo chmod 0640 /etc/zeitwart-audit/signing.key

# 6. Erster Lauf von Hand
sudo -u zeitwart-audit /opt/zeitwart-audit/.venv/bin/python -m audit_service --config /etc/zeitwart-audit/config.toml run

# 7. systemd
sudo cp /opt/zeitwart-audit/deploy/zeitwart-audit@.service /opt/zeitwart-audit/deploy/zeitwart-audit-hourly.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now zeitwart-audit-hourly.timer
systemctl list-timers 'zeitwart-audit*'

# 8. nginx: deploy/nginx-zeitwart-audit.conf anpassen (Hostname, Zertifikat, Lizenzserver-IP, Token)
```

**Schlüssel wechseln:** Neuen Schlüssel mit neuer `kid` erzeugen und dessen Public Key **zusätzlich** in `DEPENDENCY_MONITOR_PUBLIC_KEYS` eintragen. Danach `kid`/`key_file` in der Config umstellen. Den alten Schlüssel erst entfernen, wenn der erste neu signierte Report akzeptiert wurde.

**Prüfen:**
```sh
curl -fsS -H "Authorization: Bearer $TOKEN" https://<host>/dependency-report.json | head -c 200   # 200
curl -s -o /dev/null -w '%{http_code}\n' https://<host>/dependency-report.json                  # 401/403
```
