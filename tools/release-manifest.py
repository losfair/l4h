#!/usr/bin/env python3
"""Write a release directory's manifest.json (DESIGN.md §11): per architecture,
every published artifact with its kind, kernel variant, SHA-256 and size, for
installers and downstream tools to verify downloads by instead of a hash table
of their own. tools/install/install.py reads it (--manifest).

Usage: release-manifest.py DIR VERSION

Deterministic: sorted keys, no time but SOURCE_DATE_EPOCH. Every l4h-*.efi,
l4h-*.tar.xz, l4h-attest.py and l4h-manual.pdf in DIR is listed; a file of
these names this script does not know is refused, so that a new artifact is
classified here before it ships."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys

SCHEMA = 1
# (name pattern, architecture, kind, variant group or fixed variant).
# The dom0 package of x86_64 carries the installer and updater
# (install/install.py), which installs and updates the efi and bios kinds.
KINDS = (
    (r"l4h-(generic|xapic-nopcid|skim-xapic-nopcid|fl4)\.efi", "x86_64", "efi", 1),
    (r"l4h-fl4-aarch64\.efi", "aarch64", "efi", "fl4"),
    (r"l4h-bios-x86_64\.tar\.xz", "x86_64", "bios", None),
    (r"l4h-dom0-(x86_64|aarch64)\.tar\.xz", 1, "dom0", None),
    (r"l4h-debug-x86_64\.tar\.xz", "x86_64", "debug", "sel4"),
    (r"l4h-debug-fl4-(x86_64|aarch64)\.tar\.xz", 1, "debug", "fl4"),
    (r"l4h-attest\.py", "any", "attest-verifier", None),
    (r"l4h-manual\.pdf", "any", "manual", None),
)


def classify(name):
    for pattern, arch, kind, variant in KINDS:
        match = re.fullmatch(pattern, name)
        if match:
            entry = dict(kind=kind)
            if variant is not None:
                entry["variant"] = match[variant] if isinstance(variant, int) else variant
            return match[arch] if isinstance(arch, int) else arch, entry
    sys.exit("release-manifest: unknown artifact " + name)


def sha256(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def manifest(directory, version, epoch):
    architectures = {}
    for path in sorted(directory.iterdir()):
        name = path.name
        if not (re.fullmatch(r"l4h-.*\.(efi|tar\.xz)", name) or name in ("l4h-attest.py", "l4h-manual.pdf")):
            continue
        if not path.is_file() or path.is_symlink():
            sys.exit("release-manifest: not a regular file: " + name)
        arch, entry = classify(name)
        entry.update(sha256=sha256(path), size=path.stat().st_size)
        architectures.setdefault(arch, {})[name] = entry
    if not architectures:
        sys.exit("release-manifest: no artifacts in " + str(directory))
    return dict(schema=SCHEMA, version=version, source_date_epoch=epoch, architectures=architectures)


def main():
    if len(sys.argv) != 3 or not sys.argv[2]:
        sys.exit(__doc__)
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not epoch.isdigit():
        sys.exit("release-manifest: SOURCE_DATE_EPOCH must be a nonnegative Unix timestamp")
    data = manifest(Path(sys.argv[1]), sys.argv[2], int(epoch))
    sys.stdout.write(json.dumps(data, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
