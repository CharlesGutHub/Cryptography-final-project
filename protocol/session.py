# protocol/session.py
# Encrypted session — send and receive data after handshake

from crypto.aead import encrypt, decrypt
from protocol.messages import encode, decode, b64_encode, b64_decode
from protocol.handshake import send_msg, recv_msg


def session_send(conn, session_key: bytes, plaintext: str):
    """
    Encrypt and send a message over the established session.
    Encodes plaintext to bytes, encrypts with AES-GCM, sends nonce + ciphertext.
    """
    plaintext_bytes = plaintext.encode("utf-8")
    nonce,ciphertext = encrypt(session_key,plaintext_bytes)
    send_msg(conn,{"nonce":b64_encode(nonce),"ciphertext":b64_encode(ciphertext)})


def session_recv(conn, session_key: bytes) -> str:
    """
    Receive and decrypt a message from the established session.
    Reads nonce + ciphertext, decrypts with AES-GCM, returns plaintext string.
    """
    msg = recv_msg(conn)
    
    nonce      = b64_decode(msg["nonce"])
    ciphertext = b64_decode(msg["ciphertext"])
    
    plaintext = decrypt(session_key, nonce, ciphertext)
    
    return plaintext.decode("utf-8")
    