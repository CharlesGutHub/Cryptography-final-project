# crypto/aead.py
# Authenticated encryption using AES-GCM (AEAD)

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt plaintext with AES-GCM.
    Generates a random nonce for each message.
    Returns (nonce, ciphertext).
    nonce must be sent alongside the ciphertext — needed for decryption.
    """
    nonce = os.urandom(12) #il me semble qu'il y a une façon plus sécurisé de généré un nonce
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce,plaintext,None)
    return (nonce,ciphertext)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    Decrypt ciphertext with AES-GCM.
    Raises InvalidTag if the ciphertext has been tampered with.
    Returns plaintext bytes.
    """
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext