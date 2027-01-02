#!/usr/bin/env python3
"""Validate a CycloneDX SBOM produced by the release scripts.

Checks:
- bomFormat == "CycloneDX"
- specVersion == "1.5"
- Key component licences are correct (golang.org/x/text, Fortress-XS, onnxruntime)
- Prints component count on success.
"""
import json
import sys


def main(path):  # noqa: D401 - simple script
    with open(path) as f:
        bom = json.load(f)

    if bom.get("bomFormat") != "CycloneDX":
        sys.exit(f"bomFormat = {bom.get('bomFormat')!r}, want CycloneDX")

    if bom.get("specVersion") != "1.5":
        sys.exit(f"specVersion = {bom.get('specVersion')!r}, want 1.5")

    licences = {
        c["name"]: c["licenses"][0]["license"]["id"]
        for c in bom.get("components", [])
        if "name" in c and "licenses" in c and c["licenses"]
    }

    checks = {
        "golang.org/x/text": "BSD-3-Clause",
        "Fortress-XS": "Apache-2.0",
        "onnxruntime": "MIT",
    }

    for mod, expected in checks.items():
        actual = licences.get(mod)
        if actual != expected:
            sys.exit(f"{mod} licence = {actual!r}, want {expected!r}")

    print(f"SBOM OK: {len(bom.get('components', []))} components")


if __name__ == "__main__":  # pragma: no cover
    if len(sys.argv) != 2:
        sys.exit("usage: validate-sbom.py <sbom.json>")
    main(sys.argv[1])