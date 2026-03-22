# protocol/messages.py
# Handshake message serialization and deserialization

import json
import base64


def encode(data: dict) -> bytes:
    """
    Serialize a message dict to JSON bytes.
    Binary fields (bytes) must be base64-encoded first — JSON cannot handle raw bytes.
    """
    return json.dumps(data).encode("utf-8")


def decode(data: bytes) -> dict:
    """
    Deserialize JSON bytes back to a message dict.
    Base64-encoded fields are NOT automatically decoded here —
    each caller is responsible for decoding the fields it needs.
    """
    return json.loads(data.decode("utf-8"))


def b64_encode(data: bytes) -> str:
    """Encode bytes to a base64 string — for embedding binary data in JSON."""
    return base64.b64encode(data).decode("utf-8")


def b64_decode(data: str) -> bytes:
    """Decode a base64 string back to bytes."""
    return base64.b64decode(data.encode("utf-8"))