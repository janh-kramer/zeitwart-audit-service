"""CLI: python -m audit_service --config CONFIG {run,publish,keygen,verify}."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import config as config_mod
from .publish import publish
from .signing import SignatureError, keygen, parse_public_keys, verify_envelope
from .worker import KINDS, run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="audit_service", description="Zeitwart Dependency-Monitor")
    parser.add_argument("--config", type=Path, default=Path("/etc/zeitwart-audit/config.toml"))
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Prüfung ausführen und Report veröffentlichen")
    p_run.add_argument("--kind", choices=KINDS, default="audit")
    p_run.add_argument("--no-publish", action="store_true")

    sub.add_parser("publish", help="Report aus vorhandenen Zwischenergebnissen veröffentlichen")

    p_key = sub.add_parser("keygen", help="Ed25519-Signaturschlüssel erzeugen")
    p_key.add_argument("--out", type=Path, help="Pfad für den privaten Schlüssel (Default: signing.key_file)")

    p_ver = sub.add_parser("verify", help="Signierten Report prüfen und Payload ausgeben")
    p_ver.add_argument("--public-keys", required=True, help='"kid:base64[,kid:base64]"')
    p_ver.add_argument("file", type=Path)

    args = parser.parse_args(argv)

    if args.command == "verify":
        try:
            payload = verify_envelope(args.file.read_bytes(), parse_public_keys(args.public_keys))
        except SignatureError as exc:
            print(f"UNGÜLTIG: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(json.loads(payload), indent=2, ensure_ascii=False))
        return 0

    cfg = config_mod.load(args.config)

    if args.command == "keygen":
        out = args.out or cfg.signing_key_file
        try:
            pub = keygen(out)
        except FileExistsError:
            print(f"{out} existiert bereits – wird nicht überschrieben.", file=sys.stderr)
            return 1
        print(f"Privater Schlüssel: {out}")
        print(f"Für den Lizenzserver (DEPENDENCY_MONITOR_PUBLIC_KEYS): {cfg.kid}:{pub}")
        return 0

    if args.command == "run":
        snapshot = run(cfg, args.kind)
        if not args.no_publish:
            publish(cfg)
        failed = snapshot["run"]["status"] != "ok"
        errors = sum(c["status"] == "error" for r in snapshot["refs"] for c in r["checks"])
        print(f"{args.kind}: Lauf={snapshot['run']['status']} Refs={len(snapshot['refs'])} Check-Fehler={errors}")
        return 1 if failed else 0

    if args.command == "publish":
        payload = publish(cfg)
        print(f"Veröffentlicht: sequence={payload['sequence']}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
