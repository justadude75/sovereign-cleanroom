#!/usr/bin/env python3
"""Reference AWS KMS envelope plugin for `SMESH_KMS_EXEC_CMD`.

Usage:
  export AWS_KMS_KEY_ID="arn:aws:kms:us-east-1:123456789012:key/..."
  export SMESH_KMS_EXEC_CMD="python3 /app/deploy/kms/aws_kms_plugin.py"
"""
import base64
import json
import os
import subprocess
import sys


def main() -> None:
    req = json.loads(sys.stdin.read())
    action = req["action"]
    payload = bytes.fromhex(req["payload_hex"])
    key_id = os.environ["AWS_KMS_KEY_ID"]

    if action == "wrap":
        out = subprocess.check_output(
            [
                "aws", "kms", "encrypt",
                "--key-id", key_id,
                "--plaintext", base64.b64encode(payload).decode("ascii"),
                "--output", "json",
            ]
        )
        ct = base64.b64decode(json.loads(out)["CiphertextBlob"])
        sys.stdout.write(json.dumps({"result_hex": ct.hex()}))
    elif action == "unwrap":
        out = subprocess.check_output(
            [
                "aws", "kms", "decrypt",
                "--ciphertext-blob", base64.b64encode(payload).decode("ascii"),
                "--output", "json",
            ]
        )
        pt = base64.b64decode(json.loads(out)["Plaintext"])
        sys.stdout.write(json.dumps({"result_hex": pt.hex()}))
    else:
        raise ValueError(f"Unsupported KMS action: {action}")


if __name__ == "__main__":
    main()
