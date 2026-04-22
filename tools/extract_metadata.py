#!/usr/bin/env python3
"""
extract_metadata.py — FirmGuard firmware metadata extractor
=============================================================
Extracts the 48-byte FirmwareMetadata struct from an ArduPilot
firmware file (.apj, .bin, or raw) and saves it for import into
the FirmGuard app.

The struct is identified by its 4-byte magic header "FWMD".

Usage
-----
    # Extract from a full .apj file
    python3 extract_metadata.py --fw ArduCopter.apj --out metadata.bin

    # Print info without saving
    python3 extract_metadata.py --fw ArduCopter.apj --info

    # Verify the struct is valid
    python3 extract_metadata.py --fw ArduCopter.apj --verify

Struct layout (48 bytes, little-endian)
-----------------------------------------
    Offset  Size  Field
    0       4     magic       "FWMD" (0x46 0x57 0x4D 0x44)
    4       1     version     uint8, must be ≥ 1
    5       3     reserved    padding zeros
    8       4     fw_size     uint32 LE — firmware image size in bytes
    12      32    fw_hash     SHA-256 of firmware image
    44      4     timestamp   uint32 LE — Unix epoch seconds (build time)
    Total: 48 bytes

In FirmGuard app
-----------------
    Firmware Verify page → Import Metadata → select the .bin file
    (or) Settings → Firmware Metadata → import
"""

import argparse
import hashlib
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path

MAGIC     = b'FWMD'
META_SIZE = 48
META_FMT  = '<4sBxxx I 32s I'   # magic(4) + ver(1) + pad(3) + fw_size(4) + hash(32) + ts(4)


def find_metadata(data: bytes) -> tuple[int, bytes] | None:
    """Return (offset, 48-byte struct) or None if not found."""
    idx = data.find(MAGIC)
    if idx == -1:
        return None
    if idx + META_SIZE > len(data):
        return None
    return idx, data[idx: idx + META_SIZE]


def parse_struct(raw: bytes) -> dict:
    """Parse the 48-byte struct into a dict."""
    fields = struct.unpack(META_FMT, raw)
    magic, version, fw_size, fw_hash, timestamp = fields
    return {
        'magic':     magic,
        'version':   version,
        'fw_size':   fw_size,
        'fw_hash':   fw_hash,
        'timestamp': timestamp,
    }


def validate(meta: dict) -> list[str]:
    """Return list of validation error strings (empty = valid)."""
    errors = []
    if meta['magic'] != MAGIC:
        errors.append(f"Bad magic: {meta['magic'].hex()} (expected {MAGIC.hex()})")
    if meta['version'] == 0:
        errors.append("version must be ≥ 1")
    if meta['fw_size'] == 0:
        errors.append("fw_size cannot be 0")
    if meta['fw_hash'] == bytes(32):
        errors.append("fw_hash is all zeros — metadata was not populated")
    return errors


def print_info(meta: dict, offset: int) -> None:
    """Pretty-print metadata fields."""
    ts  = datetime.fromtimestamp(meta['timestamp'], tz=timezone.utc)
    print()
    print("┌─ FirmwareMetadata (48 bytes) ─────────────────────────────────┐")
    print(f"│ Offset     : 0x{offset:08X} ({offset:,} bytes into file)          │")
    print(f"│ Magic      : {meta['magic'].decode()}                                          │")
    print(f"│ Version    : {meta['version']}                                              │")
    print(f"│ FW Size    : {meta['fw_size']:,} bytes ({meta['fw_size'] / 1024:.1f} KB)               │")
    print(f"│ Timestamp  : {ts.isoformat()}                     │")
    print(f"│ SHA-256    : {meta['fw_hash'][:16].hex()}…                    │")
    print(f"│            : …{meta['fw_hash'][16:].hex()}                    │")
    print("└───────────────────────────────────────────────────────────────┘")
    print()


def verify_hash(fw_data: bytes, meta: dict) -> bool:
    """Verify the SHA-256 in the metadata matches the actual firmware data."""
    actual = hashlib.sha256(fw_data).digest()
    return actual == meta['fw_hash']


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('--fw',     type=Path, required=True,
                        help='Firmware file (.apj, .bin, or raw)')
    parser.add_argument('--out',    type=Path,
                        help='Output path for extracted 48-byte metadata struct')
    parser.add_argument('--info',   action='store_true',
                        help='Print metadata fields and exit')
    parser.add_argument('--verify', action='store_true',
                        help='Verify SHA-256 hash matches firmware binary')

    args = parser.parse_args()

    if not args.fw.exists():
        sys.exit(f"Firmware file not found: {args.fw}")

    data = args.fw.read_bytes()
    print(f"Loaded: {args.fw.name}  ({len(data):,} bytes)")

    result = find_metadata(data)
    if result is None:
        sys.exit(
            f"✗ FWMD magic not found in {args.fw.name}\n"
            "  Ensure the firmware was built with securing_firmware.h support."
        )

    offset, raw = result
    meta = parse_struct(raw)

    # Validate struct
    errors = validate(meta)
    if errors:
        print("✗ Struct validation errors:")
        for e in errors:
            print(f"  • {e}")
        sys.exit(1)

    print(f"✓ Found FWMD struct at offset 0x{offset:X}")

    if args.info or not args.out:
        print_info(meta, offset)

    if args.verify:
        # The hash should cover the firmware binary before the metadata was embedded.
        # Convention: hash covers the full .apj/firmware bytes excluding the struct itself.
        # For simplicity, hash everything before the FWMD offset (the code region).
        fw_region = data[:offset]
        if verify_hash(fw_region, meta):
            print("✓ SHA-256 hash matches firmware code region")
        else:
            actual = hashlib.sha256(fw_region).digest()
            print("✗ SHA-256 mismatch!")
            print(f"  Expected : {meta['fw_hash'].hex()}")
            print(f"  Actual   : {actual.hex()}")
            sys.exit(1)

    if args.out:
        args.out.write_bytes(raw)
        print(f"✓ Metadata saved: {args.out}  (48 bytes)")
        print()
        print("Next step: import this file in FirmGuard")
        print("  App → Firmware Verify → Import Metadata → select", args.out.name)

    if not args.info and not args.out:
        print_info(meta, offset)
        print("Tip: use --out metadata.bin to save for import into FirmGuard")


if __name__ == '__main__':
    main()
