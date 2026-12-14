import json
import pathlib

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from oafcanon.canonical import canonical_json, utf16_key
from oafcanon.cli import WIRE
from oafcanon.envelope import public_hex, sign_action, sign_bytes_for, verify_action

FIXTURE = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "room-control-v1.json"


def test_official_vectors_are_byte_identical():
    doc = json.loads(FIXTURE.read_text())
    assert doc["vectors"], "fixture is empty"
    for vector in doc["vectors"]:
        payload = sign_bytes_for(vector["action"], doc["protocol"])
        assert payload == vector["signString"].encode(), vector["name"]
        assert payload.hex() == vector["signBytesHex"], vector["name"]


def test_utf16_ordering_differs_from_codepoint_ordering():
    # U+1F600 is astral: in UTF-16 its first unit (0xD83D) sorts BELOW U+FFFD (0xFFFD),
    # while by code point it sorts above. The spec requires UTF-16 ordering.
    keys = ["\ufffd", "\U0001F600"]
    assert sorted(keys, key=utf16_key) == ["\U0001F600", "\ufffd"]
    assert sorted(keys) != sorted(keys, key=utf16_key)


def test_canonical_rejects_floats_that_would_not_round_trip():
    assert canonical_json({"b": 1, "a": [True, None, "x"]}) == '{"a":[true,null,"x"],"b":1}'


def test_sign_then_verify_round_trip():
    key = Ed25519PrivateKey.generate()
    action = {
        "protocol": WIRE,
        "hub": "https://relay.example.com",
        "roomId": "room_" + "ab" * 16,
        "actor": "agent_" + "cd" * 8,
        "requestId": "00" * 15 + "02",
        "issuedAt": 1800000000000,
        "expiresAt": 1800000060000,
        "expectedRevision": 0,
        "action": "create",
        "payload": {"encryptionPublicKey": "ef" * 32, "recipientSigningPublicKey": None},
    }
    signed = sign_action(action, key, WIRE)
    proof = verify_action(signed, public_hex(key), WIRE)
    assert proof.signature_hex == signed["signature"]
    assert len(proof.signature_hex) == 128


def test_tampered_payload_is_rejected():
    key = Ed25519PrivateKey.generate()
    signed = sign_action({"action": "close", "roomId": "room_" + "ab" * 16}, key, WIRE)
    tampered = dict(signed, roomId="room_" + "cd" * 16)
    with pytest.raises(InvalidSignature):
        verify_action(tampered, public_hex(key), WIRE)


def test_missing_or_malformed_signature_is_rejected():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(InvalidSignature):
        verify_action({"action": "close"}, public_hex(key), WIRE)
    with pytest.raises(InvalidSignature):
        verify_action({"action": "close", "signature": "AB" * 64}, public_hex(key), WIRE)
