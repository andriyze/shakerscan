"""Local and offline fixtures for cryptography posture. No external targets."""

from __future__ import annotations

import base64
import json
import ssl

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from api.capabilities.artifact import analyze_javascript_bytes
from api.capabilities.crypto_inventory import document_inventory, jose
from api.capabilities.crypto_transition import inventory, issues, lifecycle
from api.capabilities.tls import _certificate_details
from api.capabilities.tls_metadata import _server_hello, _signature, server_exchange
from api.finding_detail import build_finding_detail
from api.scan.finalizer import _posture_sections
from api.scan.posture_findings import dns_posture_findings
from api.target_posture import shape_tls
from tests.test_tls_detail_accuracy import (
    HOST,
    _cert,
    _findings,
    _inspect_real_server,
    _key,
    _observation,
)


@pytest.mark.parametrize(
    "key,expected",
    [
        (ec.generate_private_key(ec.SECP256R1()), "P-256"),
        (ed25519.Ed25519PrivateKey.generate(), "Ed25519"),
    ],
)
def test_key_is_distinct_from_certificate_signature(key, expected):
    ca = _key()
    cert = _cert(HOST, "Fixture CA", key.public_key(), ca, ca=False, sans=(HOST,))
    details = _certificate_details(cert.public_bytes(serialization.Encoding.DER), hostname=HOST)
    assert details["certificate_signature_hash"] == "sha256"
    entry = inventory(details, today="2026-12-30")["entries"][0]
    assert entry["algorithm"] == expected and entry["status"] == "deprecated"
    assert "public_ca_review_by" not in entry
    (finding,) = _findings(_observation(**details))
    assert finding["evidence"]["crypto_transition"]["role"] == "leaf"
    assert "P-384" in " ".join(build_finding_detail(finding)["fix"])


def test_omitted_root_and_server_signatures_on_local_connection(tmp_path, monkeypatch):
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = _cert("CA", "CA", root_key.public_key(), root_key, ca=True)
    leaf_key = _key()
    leaf = _cert(HOST, "CA", leaf_key.public_key(), root_key, ca=False, sans=(HOST,))
    observation = _inspect_real_server(tmp_path, monkeypatch, served=(leaf,), leaf_key=leaf_key, root=root)[
        "observation"
    ]
    assert observation["certificate_trust"] == "trusted"
    assert len(observation["certificate_chain_details"]) == 1
    if hasattr(ssl.SSLContext, "_msg_callback"):
        assert observation["handshake_signature"].startswith("rsa_")
        assert observation["handshake_group"]
        assert observation["crypto_transition"]["authentication"] == "classical_signature_observed"
        assert observation["post_quantum"]["status"] == "not_measured"
    if hasattr(ssl.SSLObject, "get_verified_chain") or hasattr(ssl._ssl._SSLSocket, "get_verified_chain"):
        ca = next(x for x in observation["crypto_transition"]["entries"] if x["role"] == "ca")
        assert ca["path"] == "local_verified" and ca["public_ca_review_by"] == "2027-03-15"


def test_dsa_unreadable_and_pq_keys_dont_depend_on_key_size():
    dsa = _findings(
        _observation(certificate_public_key_type="DSAPublicKey", certificate_public_key_bits=3072)
    )
    assert dsa[0]["severity"] == "high"
    assert "DSA certificate key" in dsa[0]["title"]
    assert not issues(
        inventory({"certificate_public_key_type": "ECPublicKey", "certificate_public_key_bits": 256})
    )
    for suffix, algorithm in ((17, "ML-DSA-44"), (19, "ML-DSA-87"), (20, "SLH-DSA"), (31, "SLH-DSA")):
        data = {"certificate_public_key_oid": f"2.16.840.1.101.3.4.3.{suffix}"}
        assert inventory(data)["entries"][0]["algorithm"] == algorithm
        assert inventory(data)["authentication"] == "unmeasured"
        if suffix == 19:
            data["handshake_signature"] = "ML-DSA-87"
            assert inventory(data)["authentication"] == "pqc_signature_observed"


def test_role_boundaries_and_group_selection():
    assert lifecycle("Ed25519", "leaf", "2028-01-01")["status"] == "disallowed"
    assert lifecycle("P-384", "leaf", "2029-01-01")["status"] == "deprecated"
    assert lifecycle("ffdhe3072", "exchange", "2033-01-01")["status"] == "disallowed"
    for group in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768"):
        report = inventory({"key_exchange_group": group})
        assert not issues(report)
        assert report["exchange_status"] == "unmeasured"
    observation = _observation(key_exchange_group="secp256r1", handshake_group="X25519MLKEM768")
    assert inventory(observation)["exchange_status"] == "pqc_hybrid"
    assert list(issues(inventory(observation))) == ["tls_transition_exchange_p_256"]
    assert issues(inventory({"key_exchange_group": "X25519"}))
    assert "disallow_on" not in lifecycle("X25519", "exchange", "2026-12-30")


def test_server_metadata_parsing_and_malformed_flights():
    for raw in (b"", b"\xff", b"\0" * 40, b"\xff" * 40):
        assert _server_hello(raw) == {}
        assert server_exchange(raw, dhe=True, tls12=True) == {}
    assert _signature(b"\x09\x06\x00\x01x") == {"handshake_signature": "ML-DSA-87"}
    assert server_exchange(bytes.fromhex("03001701010403000101"), dhe=False, tls12=True) == {
        "handshake_group": "secp256r1",
        "handshake_signature": "ecdsa_sha256",
    }
    # A 2048-bit size on its own cannot establish safe-prime provenance.
    raw = b"\x01\x00" + b"\xff" * 256 + bytes.fromhex("000102000103")
    assert server_exchange(raw, dhe=True, tls12=True)["handshake_group"] == "unidentified_dh"


@pytest.mark.parametrize("name,expected", [("dh_2048_224", "disallowed"), ("ffdhe2048", "interim")])
def test_exact_public_dh_group_identity(name, expected):
    import shutil
    import subprocess

    if not shutil.which("openssl"):
        pytest.skip("OpenSSL named parameter registry unavailable")
    result = subprocess.run(
        ["openssl", "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt", f"group:{name}"],
        capture_output=True,
    )
    if result.returncode:
        pytest.skip("OpenSSL does not support this named group")
    params = serialization.load_pem_parameters(result.stdout).parameter_numbers()

    def vector(value):
        data = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return len(data).to_bytes(2, "big") + data

    row = server_exchange(vector(params.p) + vector(params.g) + vector(3), dhe=True, tls12=True)
    assert row["handshake_group"] == name
    report = inventory({"cipher_posture_probes": [{"supported": True, **row}]}, today="2026-12-30")
    assert report["entries"][-1]["status"] == expected
    assert bool(issues(report)) == (expected == "disallowed")


def test_inventory_preserves_all_addresses_and_target_summary():
    first = _observation(
        certificate_public_key_type="RSAPublicKey",
        certificate_public_key_bits=3072,
        supported_protocols=["TLSv1.2"],
        post_quantum={"status": "not_measured"},
    )
    other = _observation(certificate_public_key_type="Ed25519PublicKey", pinned_address="192.0.2.2")
    report = _posture_sections({"baseline.tls": [first, other]})["tls"]
    assert len(report["transition_endpoints"]) == 2
    assert report["transition_endpoints"][1]["crypto_transition"]["entries"][0]["algorithm"] == "Ed25519"
    target = shape_tls(report)
    assert target["protocols"] == ["TLSv1.2"] and target["pqc_status"] == "not_measured"
    assert target["certificate"]["key_algorithm"] == "RSAPublicKey"


def test_dnskey_ds_and_dkim_are_publication_evidence():
    rows = dns_posture_findings(
        {
            "canonical_host": "example.com",
            "records": {
                "host_dnskey": [{"algorithm": 13}, {"algorithm": 15}, {"algorithm": 14}],
                "root_ds": [{"algorithm": 3}],
                "dkim_k1": ["v=DKIM1; k=ed25519; p=abc"],
                "dkim_default": ["v=DKIM1; k=ed25519; p="],
            },
        },
        make=lambda **row: row,
    )
    assert len(rows) == 4
    assert all("cryptography transition" in row["title"] for row in rows)
    assert "p=abc" not in str(rows)


def test_artifact_inventory_saves_identifiers_only():
    def segment(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    token = ".".join((segment({"alg": "ES256"}), segment({"role": "anon"}), "signaturebytes"))
    analysis = analyze_javascript_bytes(f'const t="{token}";'.encode())
    assert analysis["jwt_observations"][0]["crypto_transition"]["algorithm"] == "P-256"
    assert token not in str(analysis)
    assert jose({"alg": "EdDSA"}, "jwt")["status"] == "review"
    keys = {"keys": [{"kty": "OKP", "crv": "Ed25519", "d": "SECRET"}, {"kty": "EC", "crv": "P-256"}]}
    entries = document_inventory(json.dumps(keys).encode())
    assert len(entries) == 2 and "SECRET" not in str(entries)
    for data in (
        {"bomFormat": "CycloneDX", "components": [{"name": "blst"}, {"name": "c-kzg"}]},
        {"spdxVersion": "SPDX-2.3", "packages": [{"name": "ark-bn254"}, {"name": "py_ecc"}]},
    ):
        rows = document_inventory(json.dumps(data).encode())
        assert len(rows) == 2 and all(row["status"] == "review" for row in rows)
    assert document_inventory(b'{"name":"blst"}') == []


def test_alternate_leaf_and_past_observations_are_preserved():
    report = inventory(
        {
            "certificate_public_key_type": "RSAPublicKey",
            "certificate_public_key_bits": 3072,
            "crypto_observed_on": "2028-01-01",
            "protocol_attempts": [
                {
                    "supported": True,
                    "protocol": "TLSv1.2",
                    "certificate_key": {"public_key_curve": "secp256r1"},
                },
            ],
        }
    )
    assert report["entries"][1]["status"] == "disallowed"
    assert issues(report)["tls_transition_leaf_p_256"][2]["protocol"] == "TLSv1.2"


def test_application_crypto_inventory_in_report():
    entries = document_inventory(b'{"id_token_signing_alg_values_supported":["ES256","EdDSA","RS256"]}')
    records = {"web": [{"kind": "http_observation", "response": {"crypto_inventory": entries}}]}
    reported = _posture_sections(records)["crypto_inventory"]
    assert reported[0]["algorithm"] == "P-256" and reported[1]["status"] == "review"


def test_migration_advisories_are_info_do_not_penalize_risk_score_and_slugify_rsa():
    from scanner.risk_scoring import risk

    obs = _observation(
        certificate_public_key_type="ECPublicKey",
        certificate_public_key_curve="secp256r1",
        certificate_public_key_bits=256,
        handshake_group="X25519",
        certificate_verified_chain_details=[
            {"is_ca": False, "public_key_curve": "secp256r1", "sha256": "a" * 64},
            {"is_ca": True, "public_key_curve": "secp256r1", "sha256": "b" * 64},
        ],
        crypto_observed_on="2028-01-01",
    )
    findings = _findings(obs)
    assert findings
    assert all(f["severity"] == "info" for f in findings)
    score = risk(findings)
    assert score["score"] == 100 and score["grade"] == "A"

    # DNSSEC/DKIM migration algorithms stay info even past 2028-01-01; DSA stays high.
    dns_rows = dns_posture_findings(
        {
            "canonical_host": "example.com",
            "crypto_observed_on": "2028-01-01",
            "records": {
                "host_dnskey": [{"algorithm": 13}, {"algorithm": 15}],
                "root_ds": [{"algorithm": 3}],
                "dkim_k1": ["v=DKIM1; k=ed25519; p=abc"],
            },
        },
        make=lambda **row: row,
    )
    by_check = {row["evidence"]["check"]: row["severity"] for row in dns_rows}
    assert by_check == {
        "host_dnskey_transition_p_256": "info",
        "host_dnskey_transition_ed25519": "info",
        "root_ds_transition_dsa": "high",
        "dkim_k1_transition_ed25519": "info",
    }

    # Future RSA >=2048 deprecation produces a valid ASCII machine check ID.
    rsa_report = inventory(
        {"certificate_public_key_type": "RSAPublicKey", "certificate_public_key_bits": 2048},
        today="2029-01-01",
    )
    rsa_issues = issues(rsa_report)
    assert list(rsa_issues) == ["tls_transition_leaf_rsa_2048_plus"]
    assert rsa_issues["tls_transition_leaf_rsa_2048_plus"][1] == "info"


def test_receipt_redaction_preserves_tls_signature_schemes_and_masks_arbitrary_values():
    from api.runtime.receipts import redact_receipt_value

    for scheme in (
        "rsa_pkcs1_sha256",
        "rsa_pss_rsae_sha256",
        "rsa_pss_pss_sha384",
        "ecdsa_secp256r1_sha256",
        "ecdsa_sha256",
        "dsa_sha256",
        "Ed25519",
        "Ed448",
        "DSA",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
        "SLH-DSA",
        "0x0403",
    ):
        assert redact_receipt_value({"handshake_signature": scheme}) == {"handshake_signature": scheme}
        assert redact_receipt_value({"certificate_signature": scheme}) == {"certificate_signature": scheme}

    # Arbitrary or raw signature / token values under the same keys remain masked.
    for raw in ("deadbeef" * 8, "MEUCIQDx1234567890==", "sk_live_secret_value", "arbitrary text"):
        assert redact_receipt_value({"handshake_signature": raw}) == {"handshake_signature": "***"}
        assert redact_receipt_value({"certificate_signature": raw}) == {"certificate_signature": "***"}

    # Full observation -> receipt redaction -> finalizer projection keeps authentication accurate.
    obs = _observation(
        certificate_public_key_type="ECPublicKey",
        certificate_public_key_curve="secp256r1",
        certificate_public_key_bits=256,
        handshake_group="X25519",
        handshake_signature="ecdsa_secp256r1_sha256",
        protocol_attempts=[
            {
                "protocol": "TLSv1.3",
                "supported": True,
                "negotiated_protocol": "TLSv1.3",
                "handshake_group": "X25519",
                "handshake_signature": "ecdsa_secp256r1_sha256",
            }
        ],
    )
    redacted = redact_receipt_value(obs)
    assert redacted["handshake_signature"] == "ecdsa_secp256r1_sha256"
    tls_section = _posture_sections({"baseline.tls": [redacted]})["tls"]
    assert tls_section["handshake_signature"] == "ecdsa_secp256r1_sha256"
    assert tls_section["crypto_transition"]["authentication"] == "classical_signature_observed"
    assert all(e.get("algorithm") != "***" for e in tls_section["crypto_transition"]["entries"])

