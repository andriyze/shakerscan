from __future__ import annotations

import copy

import pytest

from api.runtime.sealed_inputs import (
    MLKEM_INPUT_SCHEMA,
    SEALED_INPUT_SCHEMA,
    SealedInputError,
    generate_lease_keys,
    generate_sealed_input_keypair,
    open_private_input,
    seal_private_input,
    validate_sealed_input_public_key,
)


AUTHORITY = {
    "lease_id": "10000000-0000-4000-8000-000000000001",
    "worker_id": "broker:worker-1",
    "plan_digest": "a" * 64,
    "target_binding_digest": "b" * 64,
    "lease_expires_at": "2026-08-23T20:00:00+00:00",
}


def test_private_input_round_trip_is_lease_bound_and_ciphertext_only():
    private_key, public_key = generate_sealed_input_keypair()
    payload = {
        "schema_version": "broker-private-scan-input/v1",
        "auth_header": "Bearer canary-secret",
        "request": {"method": "POST", "body": "canary-body"},
    }

    envelope = seal_private_input(
        payload, recipient_public_key=public_key, authority=AUTHORITY,
    )

    assert "canary-secret" not in str(envelope)
    assert "canary-body" not in str(envelope)
    assert open_private_input(
        envelope, recipient_private_key=private_key, authority=AUTHORITY,
    ) == payload
    assert validate_sealed_input_public_key(public_key) == public_key


def test_private_input_rejects_wrong_worker_key_authority_and_tamper():
    private_key, public_key = generate_sealed_input_keypair()
    other_private_key, _ = generate_sealed_input_keypair()
    envelope = seal_private_input(
        {"secret": "value"},
        recipient_public_key=public_key,
        authority=AUTHORITY,
    )

    with pytest.raises(SealedInputError, match="authentication failed"):
        open_private_input(
            envelope,
            recipient_private_key=other_private_key,
            authority=AUTHORITY,
        )
    with pytest.raises(SealedInputError, match="authority does not match"):
        open_private_input(
            envelope,
            recipient_private_key=private_key,
            authority={**AUTHORITY, "worker_id": "broker:worker-2"},
        )

    changed = copy.deepcopy(envelope)
    changed["ciphertext"] = changed["ciphertext"][:-4] + "AAAA"
    with pytest.raises(SealedInputError):
        open_private_input(
            changed,
            recipient_private_key=private_key,
            authority=AUTHORITY,
        )


def test_private_input_keys_and_envelope_shape_fail_closed():
    with pytest.raises(SealedInputError, match="wrong size"):
        validate_sealed_input_public_key("YWJj")
    private_key, public_key = generate_sealed_input_keypair()
    envelope = seal_private_input(
        {"value": 1}, recipient_public_key=public_key, authority=AUTHORITY,
    )
    envelope["unexpected"] = True
    with pytest.raises(SealedInputError, match="shape"):
        open_private_input(
            envelope,
            recipient_private_key=private_key,
            authority=AUTHORITY,
        )


def test_lease_prefers_mlkem_and_rejects_wrong_key_authority_or_tampering(monkeypatch):
    from api.fleet_routes.router import BrokerLeaseRequest

    monkeypatch.delenv("SHAKERSCAN_BROKER_REQUIRE_MLKEM", raising=False)
    keys, fields = generate_lease_keys()
    other, _ = generate_lease_keys()
    request = BrokerLeaseRequest(worker_id="worker", **fields)
    assert request.private_input_recipient == fields["private_input_mlkem1024_public_key"]
    payload = {"secret": "worker-only-canary"}
    envelope = seal_private_input(payload, recipient_public_key=request.private_input_recipient, authority=AUTHORITY)
    assert envelope["schema_version"] == MLKEM_INPUT_SCHEMA
    assert "worker-only-canary" not in str(envelope)
    assert open_private_input(envelope, recipient_private_key=keys, authority=AUTHORITY) == payload
    with pytest.raises(SealedInputError, match="authentication failed"):
        open_private_input(envelope, recipient_private_key=other, authority=AUTHORITY)
    with pytest.raises(SealedInputError, match="authority"):
        open_private_input(envelope, recipient_private_key=keys, authority={**AUTHORITY, "lease_id": "other"})
    for field in ("kem_ciphertext", "ciphertext", "nonce", "salt"):
        raw = envelope[field]
        changed = {**envelope, field: ("B" if raw[0] == "A" else "A") + raw[1:]}
        with pytest.raises(SealedInputError, match="authentication failed"):
            open_private_input(changed, recipient_private_key=keys, authority=AUTHORITY)
    with pytest.raises(SealedInputError, match="shape"):
        open_private_input({**envelope, "schema_version": SEALED_INPUT_SCHEMA},
                           recipient_private_key=keys, authority=AUTHORITY)
    with pytest.raises(ValueError):
        BrokerLeaseRequest(worker_id="worker", **{**fields, "private_input_mlkem1024_public_key": "!" * 2092})


def test_mixed_broker_versions_and_strict_mlkem_policy(monkeypatch):
    from api.fleet_routes.router import BrokerLeaseRequest
    from api.runtime import sealed_inputs

    monkeypatch.delenv("SHAKERSCAN_BROKER_REQUIRE_MLKEM", raising=False)
    keys, fields = generate_lease_keys()
    legacy = fields["private_input_public_key"]
    v1_worker = BrokerLeaseRequest(worker_id="worker", private_input_public_key=legacy)
    assert v1_worker.private_input_recipient == legacy
    # An older broker ignores v2 and encrypts only to the original field.
    envelope = seal_private_input({"v": 1}, recipient_public_key=legacy, authority=AUTHORITY)
    assert envelope["schema_version"] == SEALED_INPUT_SCHEMA
    assert open_private_input(envelope, recipient_private_key=keys, authority=AUTHORITY) == {"v": 1}
    monkeypatch.setenv("SHAKERSCAN_BROKER_REQUIRE_MLKEM", "1")
    assert v1_worker.private_input_recipient is None
    _, strict = generate_lease_keys()
    assert set(strict) == {"private_input_mlkem1024_public_key"}
    with pytest.raises(SealedInputError):
        open_private_input(envelope, recipient_private_key=keys, authority=AUTHORITY)
    with pytest.raises(SealedInputError, match="required"):
        seal_private_input({"v": 1}, recipient_public_key=legacy, authority=AUTHORITY)
    # Non-strict broker without ML-KEM support falls back to X25519 instead of HTTP 422.
    import sys

    monkeypatch.delenv("SHAKERSCAN_BROKER_REQUIRE_MLKEM", raising=False)
    for mod in (sealed_inputs, sys.modules.get("runtime.sealed_inputs")):
        if mod is not None:
            monkeypatch.setattr(mod, "MLKEM1024PublicKey", None)
    fallback_request = BrokerLeaseRequest(worker_id="worker", **fields)
    assert fallback_request.private_input_mlkem1024_public_key is None
    assert fallback_request.private_input_recipient == legacy
    with pytest.raises(ValueError):
        BrokerLeaseRequest(worker_id="worker", **{**fields, "private_input_mlkem1024_public_key": "!" * 2092})
    monkeypatch.setenv("SHAKERSCAN_BROKER_REQUIRE_MLKEM", "1")
    with pytest.raises(ValueError, match="unavailable"):
        BrokerLeaseRequest(worker_id="worker", **fields)
    monkeypatch.setattr(sealed_inputs, "MLKEM1024PrivateKey", None)
    with pytest.raises(SealedInputError, match="unavailable"):
        generate_lease_keys()
