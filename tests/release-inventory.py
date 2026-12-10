"""Verify the TLS provider and its redistributed sources in the emitted release SPDX."""

import hashlib
import json
import sys
import tomllib
from pathlib import Path


def verify(directory):
    spdx = json.loads((directory / "sbom.spdx.json").read_bytes())
    packages = spdx["packages"]
    edges = {
        (r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"])
        for r in spdx["relationships"]
    }

    def package(name):
        (entry,) = (p for p in packages if p["name"] == name)
        return entry

    assert all(p["name"] != "ring" for p in packages)
    assert ("SPDXRef-DOCUMENT", "DESCRIBES", package("syrox")["SPDXID"]) in edges
    for parent, child in (
        ("rustls", "aws-lc-rs"),
        ("rustls-webpki", "aws-lc-rs"),
        ("aws-lc-rs", "aws-lc-sys"),
    ):
        assert (package(parent)["SPDXID"], "DEPENDS_ON", package(child)["SPDXID"]) in edges

    provider = package("aws-lc-sys")
    version = provider["versionInfo"]
    crate = f"aws-lc-sys-{version}"
    lock = tomllib.loads(Path("Cargo.lock").read_text())
    (locked,) = (
        p["checksum"] for p in lock["package"] if p["name"] == "aws-lc-sys" and p["version"] == version
    )
    with (directory / "sources" / "cargo" / f"{crate}.crate").open("rb") as archive:
        assert hashlib.file_digest(archive, "sha256").hexdigest() == locked
    assert {"algorithm": "SHA256", "checksumValue": locked} in provider["checksums"]
    for notice in ("LICENSE", "aws-lc/LICENSE", "aws-lc/third_party/fiat/LICENSE"):
        assert (directory / "licenses" / crate / notice).stat().st_size > 0, notice


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
