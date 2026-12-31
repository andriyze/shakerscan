"""Read public identifiers from existing server handshakes. Never store message bytes."""

from __future__ import annotations

import hashlib
from typing import Mapping

# IANA TLS Supported Groups -> (canonical name, category).
# Categories:
# - pqc_hybrid: NIST FIPS 203 ML-KEM + classical ECDHE hybrid (RFC 10024)
# - pqc_standalone: pure NIST FIPS 203 ML-KEM
# - pqc_draft: deprecated pre-FIPS Kyber draft hybrid (upgrade to RFC 10024 ML-KEM)
# - classical: classical ECDHE / FFDHE only (vulnerable to HNDL / CRQC)
GROUPS: Mapping[int, tuple[str, str]] = {
    0x11EC: ("X25519MLKEM768", "pqc_hybrid"),
    0x11EB: ("SecP256r1MLKEM768", "pqc_hybrid"),
    0x11ED: ("SecP384r1MLKEM1024", "pqc_hybrid"),
    0x0201: ("MLKEM768", "pqc_standalone"),
    0x0202: ("MLKEM1024", "pqc_standalone"),
    0x0200: ("MLKEM512", "pqc_standalone"),
    0x6399: ("X25519Kyber768Draft00", "pqc_draft"),
    0x639A: ("SecP256r1Kyber768Draft00", "pqc_draft"),
    0x001D: ("X25519", "classical"),
    0x0017: ("secp256r1", "classical"),
    0x0018: ("secp384r1", "classical"),
    0x0019: ("secp521r1", "classical"),
    0x001E: ("X448", "classical"),
    0x0100: ("ffdhe2048", "classical"),
    0x0101: ("ffdhe3072", "classical"),
    0x0102: ("ffdhe4096", "classical"),
    0x0103: ("ffdhe6144", "classical"),
    0x0104: ("ffdhe8192", "classical"),
}

# OpenSSL named groups (RFC 7919, 3526, 5114). SHA-256 over lowercase,
# unpadded hex(p):hex(g). A bit count alone cannot identify these parameters.
_DH_GROUPS = {
    "19557b022ee01155e87a9097c7f188c6178a6ad872aa9ff3f80e6d76805c9fa8": "ffdhe2048",
    "f0b6d99ff96bebde0942214bc7bb1f7cf63366ba3ba57aeaf98734615a1a9703": "ffdhe3072",
    "16e357c261a3d1d1886bd1fa3b200c8c7b094c79485e01280321d246044ca2ac": "ffdhe4096",
    "29a59e0a2a038530fff874cf76dbf5bab27441bf88ed0639da9e63a39a5b1f84": "ffdhe6144",
    "87daccf5157c66f60b56087f69dc266550852b903b980fe3ba9c0e64836b4a80": "ffdhe8192",
    "553259ede7a9762e4fcb1acc8225740679cee407eb8612bcb320e2ccbf56b770": "modp_2048",
    "c0b72545d6b36fdae0bb0fa1df6ab8a6d3f1bfdcafccd905b67d0f0a23770af3": "modp_3072",
    "930a727294c692c643f588cf0e6e84b1a4831fc34cf4b4747669766d7b0816a7": "modp_4096",
    "c719b332f5ff68d93cd78aa518301021da5034b25bc846e510cfb65e146b078b": "modp_6144",
    "ecc02903e8c9420ca78d3f0fb7f989cb889eb73b9066e888467743be80a2a27f": "modp_8192",
    "5ccdd8d46c7eb066b724ffa81979bc60148a0663ad023f9717d655ad3723a5af": "dh_1024_160",
    "c63c6acc58019bec0e19d253dbaa7a200b3386865928ef8a575200a5a98633a9": "dh_2048_224",
    "0092f9aa465f61357b441256c9edb424810c92ce8d80d3bf4926c75a9282cdd1": "dh_2048_256",
}

_SIGNATURES = {
    0x0201: "rsa_pkcs1_sha1",
    0x0202: "dsa_sha1",
    0x0203: "ecdsa_sha1",
    0x0302: "dsa_sha224",
    0x0402: "dsa_sha256",
    0x0502: "dsa_sha384",
    0x0602: "dsa_sha512",
    0x0401: "rsa_pkcs1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "Ed25519",
    0x0808: "Ed448",
    0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512",
    0x0904: "ML-DSA-44",
    0x0905: "ML-DSA-65",
    0x0906: "ML-DSA-87",
}


def _number(data: bytes) -> int:
    return int.from_bytes(data, "big")


def _signature(data: bytes, *, tls12: bool = False) -> dict:
    if len(data) <= 4 or _number(data[2:4]) != len(data) - 4:
        return {}
    code = _number(data[:2])
    name = _SIGNATURES.get(code, f"0x{code:04x}")
    # TLS 1.2 hashes do not identify the signing curve.
    if tls12 and name.startswith("ecdsa_"):
        name = "ecdsa_" + name.split("_")[-1]
    return {"handshake_signature": name}


def server_exchange(body: bytes, *, dhe: bool, tls12: bool) -> dict:
    if dhe:
        fields = []
        for _ in range(3):
            size = _number(body[:2])
            if not 0 < size <= 2048 or size + 2 > len(body):
                return {}
            fields.append(_number(body[2 : size + 2]))
            body = body[2 + size :]
        digest = hashlib.sha256(f"{fields[0]:x}:{fields[1]:x}".encode()).hexdigest()
        group = _DH_GROUPS.get(digest, "unidentified_dh")
    else:
        if len(body) < 4 or body[0] != 3 or not 0 < body[3] <= len(body) - 4:
            return {}
        code = _number(body[1:3])
        group = GROUPS.get(code, (f"0x{code:04x}", ""))[0]
        body = body[4 + body[3] :]
    return {"handshake_group": group, **(_signature(body, tls12=True) if tls12 else {})}


def _server_hello(body: bytes) -> dict:
    if len(body) < 40 or body[34] > 32:
        return {}
    offset = 38 + body[34]
    if _number(body[offset : offset + 2]) != len(body) - offset - 2:
        return {}
    extensions = body[offset + 2 :]
    while len(extensions) >= 4:
        kind, length = _number(extensions[:2]), _number(extensions[2:4])
        if length > len(extensions) - 4:
            return {}
        if kind == 51 and length > 4 and _number(extensions[6:8]) == length - 4:
            code = _number(extensions[4:6])
            return {"handshake_group": GROUPS.get(code, (f"0x{code:04x}", ""))[0]}
        extensions = extensions[4 + length :]
    return {}


def capture_handshake(context) -> dict:
    """Only enrich completed handshakes on backends exposing CPython's optional hook."""
    identifiers = {}
    if not hasattr(context, "_msg_callback") or context._msg_callback is not None:
        return identifiers

    finite_field = False

    def observe(connection, direction, version, content_type, message_type, data):
        nonlocal finite_field
        if direction != "read" or content_type != 22 or message_type not in (2, 12, 15):
            return
        if len(data) < 4 or len(data) > 65536 or _number(data[1:4]) != len(data) - 4:
            return
        body = data[4:]
        if message_type == 2:
            identifiers.update(_server_hello(body))
            if len(body) >= 38 and body[34] <= 32:
                pos = 35 + body[34]
                # IANA DHE-DSS and DHE-RSA suites. A length such as 0x0300
                # (6144-bit DH) shares the first octet with EC named_curve.
                finite_field = _number(body[pos : pos + 2]) in {
                    0x0011,
                    0x0012,
                    0x0013,
                    0x0014,
                    0x0015,
                    0x0016,
                    0x0032,
                    0x0033,
                    0x0038,
                    0x0039,
                    0x0040,
                    0x0067,
                    0x006A,
                    0x006B,
                    0x009E,
                    0x009F,
                    0x00A2,
                    0x00A3,
                    0xCCAA,
                }
        elif message_type == 15:
            identifiers.update(_signature(body))
        elif version == 0x0303:
            identifiers.update(server_exchange(body, dhe=finite_field, tls12=True))

    try:
        context._msg_callback = observe
    except (AttributeError, TypeError, ValueError, NotImplementedError):
        pass
    return identifiers
