import hashlib
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

KEY_BITS = 2048


def make_keys():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    return rsa_key, ec_key


def legacy_checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()  # vantage:ignore py.hashlib.md5 reason="non-security cache key"


def sign(payload, key):
    return jwt.encode(payload, key, algorithm="RS256")
