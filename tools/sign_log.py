#!/usr/bin/env python3
"""
sign_log.py — FirmGuard log signing utility
============================================
Appends an Ed25519 signature to an ArduPilot .BIN log file.

The FirmGuard Flutter app verifies this signature when the log is opened.
The signature covers all bytes of the .BIN file; 64 signature bytes are
appended to the end.

Usage
-----
    # Generate a keypair (one time)
    python3 sign_log.py --keygen

    # Sign a log
    python3 sign_log.py --sign --log flight_001.bin --key private_key.pem

    # Verify a log (sanity check)
    python3 sign_log.py --verify --log flight_001.bin --pubkey public_key.pem

    # Strip signature (for testing)
    python3 sign_log.py --strip --log flight_001.bin

Requirements
------------
    pip install cryptography

See also
--------
    FirmGuard app: Settings → Import Public Key → select public_key.pem
"""

import argparse
import sys
from pathlib import Path

SIG_LEN = 64  # Ed25519 signature is always 64 bytes


def keygen(out_dir: Path) -> None:
    """Generate a fresh Ed25519 keypair and save to PEM files."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PrivateFormat, PublicFormat, NoEncryption
        )
    except ImportError:
        sys.exit("Install cryptography: pip install cryptography")

    private_key = Ed25519PrivateKey.generate()
    public_key  = private_key.public_key()

    priv_path = out_dir / "private_key.pem"
    pub_path  = out_dir / "public_key.pem"

    priv_path.write_bytes(
        private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    pub_path.write_bytes(
        public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )

    print(f"✓ Private key → {priv_path}")
    print(f"✓ Public key  → {pub_path}")
    print()
    print("IMPORTANT: Keep private_key.pem secret on the ground station.")
    print("Import public_key.pem into FirmGuard: Settings → Import Public Key")


def sign_log(log_path: Path, key_path: Path, overwrite: bool = True) -> None:
    """Sign a .BIN log and append the 64-byte signature."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
    except ImportError:
        sys.exit("Install cryptography: pip install cryptography")

    if not log_path.exists():
        sys.exit(f"Log not found: {log_path}")
    if not key_path.exists():
        sys.exit(f"Private key not found: {key_path}")

    data = log_path.read_bytes()

    # If already signed, warn and strip old signature
    if len(data) > SIG_LEN:
        # Heuristic: check if the last 64 bytes look like a sig
        # (We can't verify without the public key, so just warn)
        print(f"⚠  Log is {len(data)} bytes — signing the full file including any prior signature.")

    private_key = load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        sys.exit("Key is not an Ed25519 private key.")

    signature = private_key.sign(data)
    assert len(signature) == SIG_LEN, f"Unexpected signature length: {len(signature)}"

    out_path = log_path if overwrite else log_path.with_suffix(".signed.bin")
    with open(out_path, 'ab') as f:
        f.write(signature)

    print(f"✓ Signed: {out_path}")
    print(f"  Original size: {len(data):,} bytes")
    print(f"  Signed size:   {len(data) + SIG_LEN:,} bytes (+ 64-byte signature)")


def verify_log(log_path: Path, pubkey_path: Path) -> bool:
    """Verify the Ed25519 signature on a signed .BIN log."""
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        sys.exit("Install cryptography: pip install cryptography")

    if not log_path.exists():
        sys.exit(f"Log not found: {log_path}")
    if not pubkey_path.exists():
        sys.exit(f"Public key not found: {pubkey_path}")

    data = log_path.read_bytes()
    if len(data) <= SIG_LEN:
        print("✗ File too small to contain a signature.")
        return False

    signed_data = data[:-SIG_LEN]
    signature   = data[-SIG_LEN:]

    public_key = load_pem_public_key(pubkey_path.read_bytes())
    if not isinstance(public_key, Ed25519PublicKey):
        sys.exit("Key is not an Ed25519 public key.")

    try:
        public_key.verify(signature, signed_data)
        size_kb = len(data) / 1024
        print(f"✓ Signature VALID  ({log_path.name}, {size_kb:.1f} KB)")
        return True
    except InvalidSignature:
        print(f"✗ Signature INVALID ({log_path.name})")
        return False


def strip_signature(log_path: Path) -> None:
    """Remove the last 64 bytes (signature) from a signed log."""
    data = log_path.read_bytes()
    if len(data) <= SIG_LEN:
        sys.exit("File is too small — nothing to strip.")
    log_path.write_bytes(data[:-SIG_LEN])
    print(f"✓ Stripped signature: {log_path}  ({len(data)} → {len(data) - SIG_LEN} bytes)")


def batch_sign(log_dir: Path, key_path: Path) -> None:
    """Sign all .bin / .BIN / .log files in a directory."""
    logs = list(log_dir.glob("*.bin")) + \
           list(log_dir.glob("*.BIN")) + \
           list(log_dir.glob("*.log"))

    if not logs:
        print(f"No log files found in {log_dir}")
        return

    print(f"Found {len(logs)} log files to sign…")
    ok, failed = 0, 0
    for log in sorted(logs):
        try:
            sign_log(log, key_path)
            ok += 1
        except SystemExit as e:
            print(f"  ✗ {log.name}: {e}")
            failed += 1

    print(f"\nDone: {ok} signed, {failed} failed.")


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--keygen',  action='store_true', help='Generate Ed25519 keypair')
    mode.add_argument('--sign',    action='store_true', help='Sign a .BIN log')
    mode.add_argument('--verify',  action='store_true', help='Verify a signed .BIN log')
    mode.add_argument('--strip',   action='store_true', help='Remove signature from log')
    mode.add_argument('--batch',   action='store_true', help='Sign all logs in a directory')

    parser.add_argument('--log',    type=Path, help='.BIN log file path')
    parser.add_argument('--key',    type=Path, help='Ed25519 private key (PEM)')
    parser.add_argument('--pubkey', type=Path, help='Ed25519 public key (PEM)')
    parser.add_argument('--dir',    type=Path, default=Path('.'),
                        help='Directory for keygen output or batch signing')
    parser.add_argument('--no-overwrite', action='store_true',
                        help='Save signed log as .signed.bin instead of overwriting')

    args = parser.parse_args()

    if args.keygen:
        keygen(args.dir)

    elif args.sign:
        if not args.log:  parser.error("--log required for --sign")
        if not args.key:  parser.error("--key required for --sign")
        sign_log(args.log, args.key, overwrite=not args.no_overwrite)

    elif args.verify:
        if not args.log:    parser.error("--log required for --verify")
        if not args.pubkey: parser.error("--pubkey required for --verify")
        ok = verify_log(args.log, args.pubkey)
        sys.exit(0 if ok else 1)

    elif args.strip:
        if not args.log: parser.error("--log required for --strip")
        strip_signature(args.log)

    elif args.batch:
        if not args.key: parser.error("--key required for --batch")
        batch_sign(args.dir, args.key)


if __name__ == '__main__':
    main()
