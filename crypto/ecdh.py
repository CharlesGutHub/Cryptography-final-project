# crypto/ecdh.py
# Ephemeral ECDH key pair generation and shared secret derivation

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization


def generate_ecdh_keypair():
    """
    Generate an ephemeral ECDH key pair (P-256).
    Returns (private_key, public_key_bytes).
    Public key is serialized to PEM bytes — ready to send over network.
    """
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key().public_bytes(encoding=serialization.Encoding.PEM,format=serialization.PublicFormat.SubjectPublicKeyInfo)
    return (private_key,public_key)


def derive_shared_secret(private_key, peer_public_key_bytes: bytes) -> bytes:
    """
    Compute the ECDH shared secret from our private key and the peer's public key bytes.
    Returns raw shared secret bytes — to be passed to HKDF after.
    """
    peer_public_key = deserialize_public_key(peer_public_key_bytes)
    return private_key.exchange(ec.ECDH(),peer_public_key)
    
    


def deserialize_public_key(public_key_bytes: bytes) -> ec.EllipticCurvePublicKey:
    """
    Deserialize a PEM public key received from the network.
    """
    return serialization.load_pem_public_key(public_key_bytes)