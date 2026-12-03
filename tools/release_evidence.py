#!/usr/bin/env python3
import argparse
import hashlib
import json
import re
import shutil
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

PROJECT = "XGTX"
REPOSITORY = "https://github.com/xXGAME-TIMEXx/XGTX"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_requirements(path: Path) -> list[tuple[str, str]]:
    packages = []
    normalized_names = set()
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+!-]+)", line)
        if not match:
            raise ValueError(f"{path}:{number}: requirement must use an exact == version")
        name, version = match.groups()
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        if normalized in normalized_names:
            raise ValueError(f"{path}:{number}: duplicate normalized package name: {name}")
        normalized_names.add(normalized)
        packages.append((name, version))
    if not packages:
        raise ValueError(f"{path}: no packages found")
    return packages


def spdx_id(name: str) -> str:
    return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", name)


def generate(requirements: Path, artifacts: list[Path], output_dir: Path, commit: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("commit must be a full 40-character lowercase Git SHA")
    for artifact in artifacts:
        if not artifact.is_file():
            raise ValueError(f"artifact does not exist: {artifact}")

    output_dir.mkdir(parents=True, exist_ok=True)
    generated = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    packages = parse_requirements(requirements)
    document_id = "SPDXRef-DOCUMENT"
    sbom = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": document_id,
        "name": f"{PROJECT}-{commit[:12]}-dependencies",
        "documentNamespace": f"{REPOSITORY}/sbom/{commit}/{generated.replace(':', '').replace('-', '')}",
        "creationInfo": {
            "created": generated,
            "creators": ["Tool: XGTX release_evidence.py"],
        },
        "packages": [
            {
                "name": name,
                "SPDXID": spdx_id(name),
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
                "externalRefs": [{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": (
                        "pkg:pypi/"
                        + urllib.parse.quote(re.sub(r"[-_.]+", "-", name).lower(), safe="-")
                        + "@"
                        + urllib.parse.quote(version, safe=".-_+")
                    ),
                }],
            }
            for name, version in packages
        ],
        "relationships": [
            {
                "spdxElementId": document_id,
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": spdx_id(name),
            }
            for name, _ in packages
        ],
    }
    sbom_path = output_dir / "sbom.spdx.json"
    sbom_path.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    requirements_snapshot = output_dir / "requirements.lock.txt"
    shutil.copy2(requirements, requirements_snapshot)
    artifact_snapshots = []
    used_names = {
        requirements_snapshot.name,
        sbom_path.name,
        "release-evidence.json",
        "SHA256SUMS",
    }
    for artifact in artifacts:
        if artifact.name in used_names:
            raise ValueError(f"duplicate evidence filename: {artifact.name}")
        used_names.add(artifact.name)
        snapshot = output_dir / artifact.name
        if artifact.resolve() != snapshot.resolve():
            shutil.copy2(artifact, snapshot)
        artifact_snapshots.append(snapshot)
    evidence_files = [requirements_snapshot, sbom_path, *artifact_snapshots]
    file_records = [
        {"path": path.name, "sha256": sha256(path), "size": path.stat().st_size}
        for path in evidence_files
    ]
    evidence = {
        "schema": "xgtx-release-evidence-v1",
        "project": PROJECT,
        "repository": REPOSITORY,
        "commit": commit,
        "generated_at": generated,
        "files": file_records,
        "notes": [
            "The SPDX document covers the locked Python application dependency set.",
            "Native binary and operating-system dependencies require separate build-environment evidence.",
        ],
    }
    evidence_path = output_dir / "release-evidence.json"
    evidence_path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    checksummed = [*evidence_files, evidence_path]
    checksum_path = output_dir / "SHA256SUMS"
    checksum_path.write_text(
        "".join(f"{sha256(path)}  {path.name}\n" for path in sorted(checksummed, key=lambda item: item.name)),
        encoding="utf-8",
    )
    return evidence


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate XGTX release SBOM and evidence")
    parser.add_argument("--requirements", type=Path, default=Path("explorer/requirements.txt"))
    parser.add_argument("--artifact", action="append", type=Path, default=[])
    parser.add_argument("--output-dir", type=Path, default=Path("release-evidence"))
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    generate(args.requirements, args.artifact, args.output_dir, args.commit)


if __name__ == "__main__":
    main()
