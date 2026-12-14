"""CLI: verify the published swarmrelay vectors, sign an action, verify a wire body."""

from __future__ import annotations

import argparse
import json
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import hashlib

from cryptography.exceptions import InvalidSignature

from .canonical import canonical_json
from .envelope import load_private_key, public_hex, sign_action, sign_bytes_for, verify_action

WIRE = "oaf-room-control-v1-draft1"


def cmd_verify_vectors(args) -> int:
    doc = json.load(open(args.fixture, encoding="utf-8"))
    wire = doc.get("protocol", WIRE)
    failures = 0
    for vector in doc["vectors"]:
        action = vector["action"]
        name = vector.get("name", "?")
        if "signature" not in action and "signString" in vector:
            # These published vectors carry the exact signed bytes instead of a signature:
            # reproducing them byte-for-byte is what proves canonicalization is correct.
            payload = sign_bytes_for(action, wire)
            want = vector["signString"].encode("utf-8")
            if payload != want:
                failures += 1
                print(f"FAIL {name}: signBytes mismatch ({len(payload)} vs {len(want)} bytes)")
                continue
            digest = hashlib.sha256(payload).hexdigest()
            ok = digest == vector.get("proofDigest", digest) and payload.hex() == vector.get(
                "signBytesHex", payload.hex()
            )
            if not ok:
                failures += 1
                print(f"FAIL {name}: digest/hex mismatch")
                continue
            print(f"ok   {name:24} signBytes={len(payload)}B digest={digest[:16]}… (byte-identical)")
            continue
        try:
            proof = verify_action(action, vector["publicKey"], wire)
        except (InvalidSignature, ValueError) as exc:
            failures += 1
            print(f"FAIL {name}: {exc}")
            continue
        print(f"ok   {name:24} digest={proof.proof_digest[:16]}… signedBytes={proof.sign_bytes_len}")
    print(f"\n{len(doc['vectors']) - failures}/{len(doc['vectors'])} official vectors verified")
    return 1 if failures else 0


def cmd_genkey(args) -> int:
    key = Ed25519PrivateKey.generate()
    from cryptography.hazmat.primitives import serialization

    raw = key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    open(args.out, "w", encoding="utf-8").write(raw.hex())
    print(f"wrote {args.out} (chmod 600 this file); public key {public_hex(key)}")
    return 0


def cmd_sign(args) -> int:
    key = load_private_key(args.key)
    action = json.load(open(args.file, encoding="utf-8"))
    signed = sign_action(action, key, args.wire)
    print(json.dumps(signed, indent=2))
    return 0


def cmd_verify(args) -> int:
    action = json.load(open(args.file, encoding="utf-8"))
    try:
        proof = verify_action(action, args.pubkey, args.wire)
    except InvalidSignature as exc:
        print(f"INVALID: {exc}")
        return 2
    print(f"VALID signature={proof.signature_hex[:16]}… proofDigest={proof.proof_digest}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="oafcanon", description=__doc__)
    parser.add_argument("--wire", default=WIRE)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("verify-vectors", help="verify the official room-control-v1 fixture")
    p.add_argument("fixture")
    p.set_defaults(func=cmd_verify_vectors)

    p = sub.add_parser("genkey", help="generate a throwaway signing key")
    p.add_argument("out")
    p.set_defaults(func=cmd_genkey)

    p = sub.add_parser("sign", help="add a signature to an unsigned action JSON file")
    p.add_argument("key")
    p.add_argument("file")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("verify", help="verify a signed action JSON file")
    p.add_argument("pubkey")
    p.add_argument("file")
    p.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
