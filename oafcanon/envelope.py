"""Ed25519 envelope signing/verification for the oaf-room-control-v1-draft1 wire.

signBytes   = UTF8("<wire>\\n" + canonicalJSON(unsignedAction))
signature   = lowercaseHex(Ed25519.sign(signingPrivateKey, signBytes))
proofDigest = lowercaseHex(SHA256(signBytes))

Only public material is ever written by the verify path. Private keys are read from a
file the caller owns and never printed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import canonical_json


@dataclass(frozen=True)
class Proof:
    signature_hex: str
    proof_digest: str
    sign_bytes_len: int


def sign_bytes_for(action: dict, wire: str) -> bytes:
    unsigned = {k: v for k, v in action.items() if k != "signature"}
    return (wire + "\n" + canonical_json(unsigned)).encode("utf-8")


def sign_action(action: dict, private_key: Ed25519PrivateKey, wire: str) -> dict:
    """Return a copy of ``action`` with a fresh ``signature`` field."""
    body = {k: v for k, v in action.items() if k != "signature"}
    payload = sign_bytes_for(body, wire)
    signed = dict(body)
    signed["signature"] = private_key.sign(payload).hex()
    return signed


def verify_action(action: dict, public_key_hex: str, wire: str) -> Proof:
    """Raise InvalidSignature unless ``action`` carries a valid signature for the key."""
    if "signature" not in action:
        raise InvalidSignature("envelope has no signature field")
    sig_hex = action["signature"]
    if not isinstance(sig_hex, str) or len(sig_hex) != 128 or sig_hex.lower() != sig_hex:
        raise InvalidSignature("signature must be 128 lowercase hex characters")
    payload = sign_bytes_for(action, wire)
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
    public.verify(bytes.fromhex(sig_hex), payload)
    return Proof(sig_hex, hashlib.sha256(payload).hexdigest(), len(payload))


def load_private_key(path: str) -> Ed25519PrivateKey:
    raw = bytes.fromhex(open(path, encoding="utf-8").read().strip())
    if len(raw) != 32:
        raise ValueError("private key file must contain 32 bytes of lowercase hex")
    return Ed25519PrivateKey.from_private_bytes(raw)


def public_hex(private_key: Ed25519PrivateKey) -> str:
    from cryptography.hazmat.primitives import serialization

    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()
