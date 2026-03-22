# protocol/handshake.py
# Handshake logic — client and server side

import os
import hmac, hashlib
import json
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

from crypto.certs import load_certificate, load_private_key, verify_certificate, cert_to_bytes, cert_from_bytes
from crypto.ecdh import generate_ecdh_keypair, derive_shared_secret
from crypto.hkdf import derive_session_key
from crypto.aead import encrypt, decrypt
from protocol.messages import encode, decode, b64_encode, b64_decode


# ─── Server side ─────────────────────────────────────────────────────────────

def server_handshake(conn, server_cert_path, server_key_path, ca_cert_path):
    """
    Perform the full handshake from the server side.
    Steps:
        1. Receive ClientHello (nonce_client, client_cert, client_ecdh_pub)
        2. Verify client certificate against CA
        3. Generate nonce_server and ephemeral ECDH keypair
        4. Sign (nonce_client + nonce_server + server_ecdh_pub) with server private key
        5. Send ServerHello (nonce_server, server_cert, server_ecdh_pub, signature)
        6. Derive session key from shared secret + nonces
        7. Receive and verify Finished from client
        8. Send Finished to client
    Returns session_key if handshake succeeds, raises Exception otherwise.
    """

    # Step 1 — receive ClientHello
    msg = recv_msg(conn)
    assert msg["type"] == "ClientHello"
    nonce_client      = b64_decode(msg["nonce_client"])
    client_cert       = cert_from_bytes(b64_decode(msg["cert"]))
    client_ecdh_pub   = b64_decode(msg["ecdh_pub"])
    client_signature  = b64_decode(msg["signature"])

    # Step 2 — verify client certificate against CA
    ca_cert = load_certificate(ca_cert_path)
    if not verify_certificate(client_cert, ca_cert):
        raise Exception("[Handshake] Invalid client certificate")

    # Verify client signature over (nonce_client + client_ecdh_pub)
    # This proves the client owns the private key matching its certificate
    if not verify_signature(client_cert, client_signature, nonce_client, client_ecdh_pub):
        raise Exception("[Handshake] Invalid client signature")

    # Step 3 — generate nonce_server and ephemeral ECDH keypair
    nonce_server              = os.urandom(32)
    server_ecdh_priv, server_ecdh_pub = generate_ecdh_keypair()

    # Step 4 — sign (nonce_client + nonce_server + server_ecdh_pub) with server private key
    # Including nonce_client binds the signature to this specific session
    server_key = load_private_key(server_key_path)
    signature  = sign_data(server_key, nonce_client, nonce_server, server_ecdh_pub)

    # Step 5 — send ServerHello
    server_cert = load_certificate(server_cert_path)
    send_msg(conn, {
        "type":         "ServerHello",
        "nonce_server": b64_encode(nonce_server),
        "cert":         b64_encode(cert_to_bytes(server_cert)),
        "ecdh_pub":     b64_encode(server_ecdh_pub),
        "signature":    b64_encode(signature)
    })

    # Step 6 — derive session key
    # shared_secret comes from our ECDH private key + client's ECDH public key
    shared_secret = derive_shared_secret(server_ecdh_priv, client_ecdh_pub)
    session_key   = derive_session_key(shared_secret, nonce_client, nonce_server)

    # Step 7 — receive and verify Finished from client
    # The MAC proves the client derived the same session key
    finished_msg      = recv_msg(conn)
    assert finished_msg["type"] == "Finished"
    client_mac        = b64_decode(finished_msg["mac"])
    expected_client_mac = compute_finished_mac(
        session_key,
        nonce_client,
        nonce_server,
        client_ecdh_pub,
        server_ecdh_pub
    )
    if not hmac.compare_digest(client_mac, expected_client_mac):
        raise Exception("[Handshake] Finished MAC verification failed")

    # Step 8 — send Finished to client
    # Server computes its own MAC so the client can verify symmetrically
    server_mac = compute_finished_mac(
        session_key,
        nonce_server,       # order swapped to distinguish server MAC from client MAC
        nonce_client,
        server_ecdh_pub,
        client_ecdh_pub
    )
    send_msg(conn, {
        "type": "Finished",
        "mac":  b64_encode(server_mac)
    })

    print("[Handshake] Server handshake complete")
    return session_key


# ─── Client side ─────────────────────────────────────────────────────────────

def client_handshake(conn, client_cert_path, client_key_path, ca_cert_path):
    """
    Perform the full handshake from the client side.
    Steps:
        1. Generate nonce_client and ephemeral ECDH keypair
        2. Sign (nonce_client + client_ecdh_pub) with client private key
        3. Send ClientHello (nonce_client, client_cert, client_ecdh_pub, signature)
        4. Receive ServerHello (nonce_server, server_cert, server_ecdh_pub, signature)
        5. Verify server certificate against CA
        6. Verify server signature
        7. Derive session key from shared secret + nonces
        8. Send Finished to server
        9. Receive and verify Finished from server
    Returns session_key if handshake succeeds, raises Exception otherwise.
    """
    # Step 1 — generate nonce and ephemeral ECDH keypair
    nonce_client = os.urandom(32)
    client_ecdh_priv, ecdh_pub_bytes = generate_ecdh_keypair()

    # Step 2 — sign (nonce_client + client_ecdh_pub) with client private key
    client_key = load_private_key(client_key_path)
    signature = sign_data(client_key, nonce_client, ecdh_pub_bytes)

    # Step 3 — send ClientHello
    client_cert = load_certificate(client_cert_path)
    send_msg(conn, {
        "type":         "ClientHello",
        "nonce_client": b64_encode(nonce_client),
        "cert":         b64_encode(cert_to_bytes(client_cert)),
        "ecdh_pub":     b64_encode(ecdh_pub_bytes),
        "signature":    b64_encode(signature)
    })

    # Step 4 — receive ServerHello
    msg = recv_msg(conn)
    assert msg["type"] == "ServerHello"
    nonce_server     = b64_decode(msg["nonce_server"])
    server_cert      = cert_from_bytes(b64_decode(msg["cert"]))
    server_ecdh_pub  = b64_decode(msg["ecdh_pub"])
    server_signature = b64_decode(msg["signature"])

    # Step 5 — verify server certificate against CA
    ca_cert = load_certificate(ca_cert_path)
    if not verify_certificate(server_cert, ca_cert):
        raise Exception("[Handshake] Invalid server certificate")

    # Step 6 — verify server signature over (nonce_client + nonce_server + server_ecdh_pub)
    # This proves the server owns the private key matching its certificate
    if not verify_signature(server_cert, server_signature, nonce_client, nonce_server, server_ecdh_pub):
        raise Exception("[Handshake] Invalid server signature")

    # Step 7 — derive session key
    shared_secret = derive_shared_secret(client_ecdh_priv, server_ecdh_pub)
    session_key   = derive_session_key(shared_secret, nonce_client, nonce_server)

    # Step 8 — send Finished to server
    # MAC computed over all key material to prove we derived the same session key
    client_mac = compute_finished_mac(
        session_key,
        nonce_client,
        nonce_server,
        ecdh_pub_bytes,   # client ecdh pub
        server_ecdh_pub
    )
    send_msg(conn, {
        "type": "Finished",
        "mac":  b64_encode(client_mac)
    })

    # Step 9 — receive and verify Finished from server
    finished_msg = recv_msg(conn)
    assert finished_msg["type"] == "Finished"
    server_mac = b64_decode(finished_msg["mac"])

    expected_server_mac = compute_finished_mac(
        session_key,
        nonce_server,     # order swapped — distinguishes server MAC from client MAC
        nonce_client,
        server_ecdh_pub,
        ecdh_pub_bytes
    )
    if not hmac.compare_digest(server_mac, expected_server_mac):
        raise Exception("[Handshake] Finished MAC verification failed")

    print("[Handshake] Client handshake complete")
    return session_key


# ─── Shared helpers ───────────────────────────────────────────────────────────

def send_msg(conn, msg: dict):
    """
    Serialize and send a message over the socket.
    Prefixes the message with its length (4 bytes) so the receiver knows how many bytes to read.
    """
    data = encode(msg)
    conn.sendall(len(data).to_bytes(4,'big')+data)


def recv_msg(conn) -> dict:
    """
    Receive and deserialize a message from the socket.
    Reads the 4-byte length prefix first, then reads exactly that many bytes.
    """
    length = int.from_bytes(conn.recv(4), 'big')
    data = conn.recv(length)
    return decode(data)


def sign_data(private_key, *data_parts: bytes) -> bytes:
    """
    Sign the concatenation of all data_parts with the private key (ECDSA SHA-256).
    Returns signature bytes.
    """
    return private_key.sign(b"".join(data_parts), ec.ECDSA(hashes.SHA256()))


def verify_signature(cert, signature: bytes, *data_parts: bytes) -> bool:
    """
    Verify a signature against the public key in a certificate.
    Returns True if valid, False otherwise.
    """
    try:
        cert.public_key().verify(signature, b"".join(data_parts),ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def compute_finished_mac(session_key: bytes, *data_parts: bytes) -> bytes:
    """
    Compute a MAC over all handshake messages to confirm both sides derived the same session key.
    Use HMAC-SHA256.
    """
    return hmac.new(session_key, b"".join(data_parts), hashlib.sha256).digest()