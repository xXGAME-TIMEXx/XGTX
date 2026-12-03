#!/usr/bin/env python3
import argparse
import json
import os
import sqlite3
import time
import urllib.request
from pathlib import Path

MAX_HEALTH_RESPONSE_BYTES = 64 * 1024


def verify_database(database: Path) -> None:
    if not database.is_file():
        raise RuntimeError(f"database does not exist: {database}")
    uri = f"file:{database.resolve().as_posix()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as connection:
        row = connection.execute("PRAGMA integrity_check").fetchone()
    if not row or row[0] != "ok":
        raise RuntimeError("database integrity check failed")


def backup(database: Path, backup_dir: Path, retain: int) -> Path:
    if retain < 1 or retain > 365:
        raise ValueError("retain must be between 1 and 365")
    verify_database(database)
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    destination = backup_dir / f"index-{stamp}-{time.time_ns()}.sqlite3"
    partial = destination.with_suffix(".sqlite3.partial")
    try:
        with sqlite3.connect(database) as source, sqlite3.connect(partial) as target:
            source.backup(target)
        verify_database(partial)
        os.chmod(partial, 0o600)
        os.replace(partial, destination)
    finally:
        partial.unlink(missing_ok=True)

    backups = sorted(backup_dir.glob("index-*.sqlite3"), reverse=True)
    for expired in backups[retain:]:
        expired.unlink()
    return destination


def health(url: str) -> dict:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status != 200:
            raise RuntimeError(f"indexer health returned HTTP {response.status}")
        raw = response.read(MAX_HEALTH_RESPONSE_BYTES + 1)
    if len(raw) > MAX_HEALTH_RESPONSE_BYTES:
        raise RuntimeError("indexer health response exceeded 64 KiB")
    try:
        payload = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise RuntimeError("indexer health response is invalid JSON") from error
    height = payload.get("latest_height") if isinstance(payload, dict) else None
    if (not isinstance(payload, dict) or payload.get("ok") is not True
            or not isinstance(height, int) or isinstance(height, bool) or height < 0):
        raise RuntimeError("indexer health response is invalid")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Back up and verify the XGTX indexer")
    parser.add_argument("--database", default="/var/lib/xgtx-indexer/index.sqlite3")
    parser.add_argument("--backup-dir", default="/var/backups/xgtx-indexer/data")
    parser.add_argument("--retain", type=int, default=14)
    parser.add_argument("--health-url", default="http://127.0.0.1:48400/health")
    args = parser.parse_args()
    if args.retain < 1 or args.retain > 365:
        parser.error("retain must be between 1 and 365")
    backup_path = backup(Path(args.database), Path(args.backup_dir), args.retain)
    result = {
        "health": health(args.health_url),
        "backup": str(backup_path),
    }
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
