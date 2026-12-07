#!/usr/bin/env python3
"""Reference HashiCorp Vault Transit envelope plugin for `SMESH_KMS_EXEC_CMD`.

Usage:
  export VAULT_ADDR="https://vault.internal:8200"
  export VAULT_TOKEN="hvs...."
  export VAULT_TRANSIT_KEY="sovereign-mesh-kek"
  export SMESH_KMS_EXEC_CMD="python3 /app/deploy/kms/vault_transit_plugin.py"
"""
import base64
import json
import os
import sys
import urllib.request


def vault_post(path: str, body: dict) -> dict:
    url = os.environ["VAULT_ADDR"].rstrip("/") + path
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"X-Vault-Token": os.environ["VAULT_TOKEN"], "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))["data"]


def main() -> None:
    req = json.loads(sys.stdin.read())
    action = req["action"]
    payload = bytes.fromhex(req["payload_hex"])
    key_name = os.environ.get("VAULT_TRANSIT_KEY", "sovereign-mesh-kek")

    if action == "wrap":
        res = vault_post(
            f"/v1/transit/encrypt/{key_name}",
            {"plaintext": base64.b64encode(payload).decode("ascii")},
        )
        ct_bytes = res["ciphertext"].encode("utf-8")
        sys.stdout.write(json.dumps({"result_hex": ct_bytes.hex()}))
    elif action == "unwrap":
        res = vault_post(
            f"/v1/transit/decrypt/{key_name}",
            {"ciphertext": payload.decode("utf-8")},
        )
        pt = base64.b64decode(res["plaintext"])
        sys.stdout.write(json.dumps({"result_hex": pt.hex()}))
    else:
        raise ValueError(f"Unsupported KMS action: {action}")


if __name__ == "__main__":
    main()
