#!/usr/bin/env python3
"""Self-contained HMAC-authenticated local KMS envelope plugin for CI & offline verification."""
import hashlib
import hmac
import json
import os
import sys


def _derive_mask(secret: bytes, nonce: bytes, n: int) -> bytes:
    out = bytearray()
    ctr = 0
    while len(out) < n:
        out.extend(hashlib.sha256(secret + nonce + ctr.to_bytes(4, "little")).digest())
        ctr += 1
    return bytes(out[:n])


def main() -> None:
    req = json.loads(sys.stdin.read())
    action = req["action"]
    payload = bytes.fromhex(req["payload_hex"])
    kek_secret = os.environ.get("SMESH_TEST_KMS_SECRET", "sovereign-mesh-ci-kms-root").encode("utf-8")

    if action == "wrap":
        nonce = os.urandom(16)
        mask = _derive_mask(kek_secret, nonce, len(payload))
        ct = bytes(a ^ b for a, b in zip(payload, mask))
        tag = hmac.new(kek_secret, nonce + ct, hashlib.sha256).digest()
        sys.stdout.write(json.dumps({"result_hex": (nonce + ct + tag).hex()}))
    elif action == "unwrap":
        nonce, ct, tag = payload[:16], payload[16:-32], payload[-32:]
        expected = hmac.new(kek_secret, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("KMS envelope MAC verification failed")
        mask = _derive_mask(kek_secret, nonce, len(ct))
        pt = bytes(a ^ b for a, b in zip(ct, mask))
        sys.stdout.write(json.dumps({"result_hex": pt.hex()}))
    else:
        raise ValueError(f"Unsupported KMS action: {action}")


if __name__ == "__main__":
    main()
