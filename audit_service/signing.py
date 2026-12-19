"""Ed25519-Signatur über die exakten Payload-Bytes (keine Kanonisierung nötig).

Envelope: {"kid", "alg": "Ed25519", "payload_b64", "sig_b64"}. Der Empfänger prüft die
Signatur über base64decode(payload_b64) und parst den Payload erst danach.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

ALG = "Ed25519"


class SignatureError(Exception):
    pass


def keygen(path: Path) -> str:
    """Erzeugt einen neuen privaten Schlüssel (0600, nie überschreiben); gibt den Public Key (base64) zurück."""
    key = SigningKey.generate()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(base64.b64encode(bytes(key)) + b"\n")
    return base64.b64encode(bytes(key.verify_key)).decode()


def load_signing_key(path: Path) -> SigningKey:
    seed = base64.b64decode(path.read_text().strip(), validate=True)
    if len(seed) != 32:
        raise SignatureError("Signaturschlüssel muss 32 Byte (base64) sein")
    return SigningKey(seed)


def public_key_b64(key: SigningKey) -> str:
    return base64.b64encode(bytes(key.verify_key)).decode()


def envelope(payload: bytes, key: SigningKey, kid: str) -> bytes:
    sig = key.sign(payload).signature
    return json.dumps(
        {
            "kid": kid,
            "alg": ALG,
            "payload_b64": base64.b64encode(payload).decode(),
            "sig_b64": base64.b64encode(sig).decode(),
        },
        sort_keys=True,
    ).encode()


def parse_public_keys(spec: str) -> dict[str, VerifyKey]:
    """Format wie im Lizenzserver: "kid:base64,kid2:base64"."""
    keys: dict[str, VerifyKey] = {}
    for part in filter(None, (p.strip() for p in spec.split(","))):
        kid, _, b64 = part.partition(":")
        raw = base64.b64decode(b64, validate=True)
        if not kid or len(raw) != 32:
            raise SignatureError(f"Ungültiger Public Key: {part!r}")
        keys[kid] = VerifyKey(raw)
    return keys


def verify_envelope(data: bytes, keys: dict[str, VerifyKey]) -> bytes:
    """Gibt die verifizierten Payload-Bytes zurück oder wirft SignatureError."""
    try:
        env = json.loads(data)
        kid, alg = env["kid"], env["alg"]
        payload = base64.b64decode(env["payload_b64"], validate=True)
        sig = base64.b64decode(env["sig_b64"], validate=True)
    except (ValueError, KeyError, TypeError) as exc:
        raise SignatureError(f"Envelope unlesbar: {exc}") from None
    if alg != ALG:
        raise SignatureError(f"Algorithmus nicht unterstützt: {alg!r}")
    if kid not in keys:
        raise SignatureError(f"Unbekannte kid: {kid!r}")
    try:
        keys[kid].verify(payload, sig)
    except BadSignatureError:
        raise SignatureError("Signatur ungültig") from None
    return payload
