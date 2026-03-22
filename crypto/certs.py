# crypto/certs.py
# Certificate loading and verification utilities

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import load_pem_x509_certificate
from cryptography.exceptions import InvalidSignature
import datetime


def load_certificate(path: str) -> x509.Certificate:
    """Load a PEM certificate from disk."""
    with open(path, "rb") as f:
        data = f.read()
    return load_pem_x509_certificate(data)



def load_private_key(path: str) -> ec.EllipticCurvePrivateKey:
    """Load a PEM private key from disk."""
    with open(path,"rb") as f:
        data = f.read()
    return serialization.load_pem_private_key(data,password=None)



def verify_certificate(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    """
    Verify that a certificate was signed by the CA.
    Check: signature validity + expiry date.
    """
    if cert.not_valid_after_utc < datetime.datetime.now(datetime.timezone.utc):
        return False
    
    try:
        ca_cert.public_key().verify(cert.signature,cert.tbs_certificate_bytes,ec.ECDSA(cert.signature_hash_algorithm))
    except InvalidSignature:
        return False
    
    return True


def get_public_key_bytes(cert: x509.Certificate) -> bytes:
    """Extract the public key from a certificate as raw bytes (for sending over network)."""
    pkey = cert.public_key()
    pkey_bytes = pkey.public_bytes(encoding=serialization.Encoding.PEM,format=serialization.PublicFormat.SubjectPublicKeyInfo)
    
    return pkey_bytes


def cert_to_bytes(cert: x509.Certificate) -> bytes:
    """Serialize a certificate to PEM bytes (for sending over network)."""
    return cert.public_bytes(serialization.Encoding.PEM)


def cert_from_bytes(data: bytes) -> x509.Certificate:
    """Deserialize a certificate from PEM bytes (received from network)."""
    return load_pem_x509_certificate(data)