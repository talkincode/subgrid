#!/usr/bin/env python3
"""
Encrypt a Subnetra mobile Spoke configuration into a password-protected
SubLink QR URI (`sublink://v1/...`) or `.sublink` JSON envelope.

Requires `cryptography` (or `pip install cryptography`).
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD = b"sublink-config-v1"
ITERATIONS = 210_000


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def main() -> None:
    p = argparse.ArgumentParser(description="Pack an encrypted SubLink config for QR or file import")
    p.add_argument("--input", required=True, help="Input plaintext JSON payload file")
    p.add_argument("--out", help="Output .sublink file path (prints sublink://v1/... URI if omitted)")
    p.add_argument("--password", help="Encryption passphrase (prompts interactively if omitted)")
    args = p.parse_args()

    with open(args.input, "r", encoding="utf-8") as f:
        payload = json.load(f)

    password = args.password or getpass.getpass("Passphrase: ")
    if not password:
        sys.exit("Passphrase cannot be empty")

    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS, dklen=32)
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, AAD)

    envelope = {
        "format": "sublink_config_v1",
        "kdf": "pbkdf2-sha256",
        "iterations": ITERATIONS,
        "salt": b64url(salt),
        "nonce": b64url(nonce),
        "ciphertext": b64url(ciphertext),
    }
    env_json = json.dumps(envelope, separators=(",", ":"))

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(env_json)
        print(f"Wrote encrypted config to {args.out}")
    else:
        print("sublink://v1/" + b64url(env_json.encode("utf-8")))


if __name__ == "__main__":
    main()
