"""Authenticated checkpoint export. Operator must store key and anchors independently."""
import hashlib
import hmac
from .store import canonical


def sign_checkpoint(checkpoint, key):
    if len(key) < 32:
        raise ValueError("Checkpoint key must contain at least 32 characters")
    return {"checkpoint": checkpoint, "algorithm": "HMAC-SHA256/sx-json-v1", "signature": hmac.new(key.encode(), canonical(checkpoint), hashlib.sha256).hexdigest()}


def verify_checkpoint(anchor, key):
    expected = sign_checkpoint(anchor["checkpoint"], key)
    if anchor.get("algorithm") != expected["algorithm"] or not hmac.compare_digest(anchor.get("signature", ""), expected["signature"]):
        raise ValueError("Checkpoint authentication failed")
    return anchor["checkpoint"]
