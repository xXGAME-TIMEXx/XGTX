#!/usr/bin/env python3
import argparse
import json
import os
import platform
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def command_output(command: list[str]) -> str:
    try:
        result = subprocess.run(
            command,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=30,
        )
    except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        return f"unavailable: {type(error).__name__}"
    return result.stdout.strip()


def capture(commit: str) -> dict:
    if len(commit) != 40 or any(character not in "0123456789abcdef" for character in commit):
        raise ValueError("commit must be a full 40-character lowercase Git SHA")
    packages = []
    package_output = command_output(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\n"])
    if not package_output.startswith("unavailable:"):
        packages = [
            {"name": name, "version": version}
            for line in package_output.splitlines()
            if "\t" in line
            for name, version in [line.split("\t", 1)]
        ]
    return {
        "schema": "xgtx-build-environment-v1",
        "commit": commit,
        "captured_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "runner": {
            "image": os.environ.get("ImageOS", "unknown"),
            "image_version": os.environ.get("ImageVersion", "unknown"),
            "architecture": platform.machine(),
            "kernel": platform.release(),
            "platform": platform.platform(),
        },
        "tools": {
            "cmake": command_output(["cmake", "--version"]).splitlines()[0],
            "gcc": command_output(["gcc", "--version"]).splitlines()[0],
            "git": command_output(["git", "--version"]).splitlines()[0],
            "python": platform.python_version(),
        },
        "installed_debian_packages": sorted(packages, key=lambda item: item["name"]),
        "limitations": [
            "This records the GitHub-hosted evidence runner, not an independent native release builder.",
            "It does not prove reproducibility or source-to-binary correspondence for previously published binaries.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Capture the release-evidence runner environment")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(capture(args.commit), indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
