# crypto/hkdf.py
# Session key derivation using HKDF

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def derive_session_key(shared_secret: bytes, nonce_client: bytes, nonce_server: bytes) -> bytes:
    """
    Derive a 32-byte session key from the ECDH shared secret and both nonces.
    The nonces are concatenated as the 'info' parameter to bind the key to this session.
    """
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=nonce_client + nonce_server,
    ).derive(shared_secret)