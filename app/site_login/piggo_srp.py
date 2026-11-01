"""Piggo's published SRP-6a group and PBKDF2 password derivation."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass


PIGGO_SRP_GROUP = (
    "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A3"
    "7329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8"
    "083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F"
    "97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97"
    "B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F877485445"
    "23B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF87"
    "4E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B"
    "5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73"
)
_MODULUS = int(PIGGO_SRP_GROUP, 16)
_WIDTH = len(PIGGO_SRP_GROUP) // 2
_HEX = re.compile(r"(?:[a-fA-F0-9]{2})+")
_PROOF = re.compile(r"[a-fA-F0-9]{64}")


@dataclass(frozen=True)
class PiggoSrpProof:
    a_hex: str
    m1_hex: str
    expected_m2_hex: str


def _unhex(value: str) -> bytes:
    if not isinstance(value, str) or _HEX.fullmatch(value) is None:
        raise ValueError("Piggo SRP 十六进制参数无效")
    return bytes.fromhex(value)


def _pad(value: int) -> bytes:
    if value < 0 or value >= _MODULUS:
        raise ValueError("Piggo SRP 整数超出范围")
    return value.to_bytes(_WIDTH, "big")


def _hash(*values: bytes) -> bytes:
    digest = hashlib.sha256()
    for value in values:
        digest.update(value)
    return digest.digest()


def piggo_srp_proof(
    identity: str,
    salt_hex: str,
    b_public_hex: str,
    password: str,
    *,
    private_bytes: bytes | None = None,
) -> PiggoSrpProof:
    """Generate one proof; the private exponent is fresh for every login."""
    if (
        not isinstance(identity, str) or not identity or len(identity) > 256
        or not isinstance(password, str) or not password
        or not isinstance(salt_hex, str) or not 32 <= len(salt_hex) <= 128
        or not isinstance(b_public_hex, str) or not b_public_hex
        or len(b_public_hex) > len(PIGGO_SRP_GROUP)
    ):
        raise ValueError("Piggo SRP 挑战参数无效")
    salt = _unhex(salt_hex)
    server_public = int.from_bytes(_unhex(b_public_hex), "big")
    if not 0 < server_public < _MODULUS:
        raise ValueError("Piggo SRP 服务器公钥无效")
    private = secrets.token_bytes(32) if private_bytes is None else bytes(private_bytes)
    if len(private) != 32 or not any(private):
        raise ValueError("Piggo SRP 随机私钥无效")
    private_value = int.from_bytes(private, "big")
    public_value = pow(2, private_value, _MODULUS)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 210_000, 32)
    x = int.from_bytes(_hash(salt, _hash(identity.encode("utf-8") + b":", derived)), "big")
    u = int.from_bytes(_hash(_pad(public_value), _pad(server_public)), "big")
    if not u:
        raise ValueError("Piggo SRP 混合参数无效")
    k = int.from_bytes(_hash(bytes.fromhex(PIGGO_SRP_GROUP), _pad(2)), "big")
    base = (server_public - k * pow(2, x, _MODULUS)) % _MODULUS
    if not base:
        raise ValueError("Piggo SRP 会话参数无效")
    session = pow(base, private_value + u * x, _MODULUS)
    session_key = _hash(_pad(session))
    xor = bytes(left ^ right for left, right in zip(_hash(bytes.fromhex(PIGGO_SRP_GROUP)), _hash(_pad(2))))
    m1 = _hash(xor, _hash(identity.encode("utf-8")), salt, _pad(public_value), _pad(server_public), session_key)
    m2 = _hash(_pad(public_value), m1, session_key)
    return PiggoSrpProof(_pad(public_value).hex(), m1.hex(), m2.hex())


def verify_piggo_srp_m2(expected: str, actual: object) -> bool:
    if (
        not isinstance(expected, str) or _PROOF.fullmatch(expected) is None
        or not isinstance(actual, str) or _PROOF.fullmatch(actual) is None
    ):
        return False
    return hmac.compare_digest(expected.lower(), actual.lower())
