#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import sqlite3
import time
import urllib.request
from pathlib import Path

MAX_HEALTH_RESPONSE_BYTES = 64 * 1024


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_database(database: Path) -> None:
    if database.is_symlink():
        raise RuntimeError("database must not be a symbolic link")
    if not database.is_file():
        raise RuntimeError(f"database does not exist: {database}")
    uri = f"file:{database.resolve().as_posix()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as connection:
        row = connection.execute("PRAGMA integrity_check").fetchone()
    if not row or row[0] != "ok":
        raise RuntimeError("database integrity check failed")


def latest_height(database: Path) -> int:
    uri = f"file:{database.resolve().as_posix()}?mode=ro"
    try:
        with sqlite3.connect(uri, uri=True) as connection:
            row = connection.execute("SELECT MAX(height) FROM snapshots").fetchone()
    except sqlite3.DatabaseError as error:
        raise RuntimeError("restored database does not contain a readable snapshots table") from error
    if not row or not isinstance(row[0], int) or isinstance(row[0], bool) or row[0] < 0:
        raise RuntimeError("restored database does not contain a valid indexed height")
    return row[0]


def backup(database: Path, backup_dir: Path, retain: int) -> Path:
    if retain < 1 or retain > 365:
        raise ValueError("retain must be between 1 and 365")
    verify_database(database)
    if backup_dir.is_symlink():
        raise RuntimeError("backup directory must not be a symbolic link")
    backup_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    if not backup_dir.is_dir() or backup_dir.is_symlink():
        raise RuntimeError("backup directory must be a real directory")
    os.chmod(backup_dir, 0o700)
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


def restore_drill(source: Path, restore_dir: Path) -> dict:
    """Restore one backup into an isolated path and verify the copied database."""
    if source.is_symlink():
        raise RuntimeError("backup source must not be a symbolic link")
    verify_database(source)
    source_hash = sha256(source)
    if restore_dir.is_symlink():
        raise RuntimeError("restore directory must not be a symbolic link")
    restore_dir.mkdir(parents=True, exist_ok=True)
    if not restore_dir.is_dir() or restore_dir.is_symlink():
        raise RuntimeError("restore directory must be a real directory")
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    destination = restore_dir / f"restore-{stamp}-{time.time_ns()}.sqlite3"
    partial = destination.with_suffix(".sqlite3.partial")
    try:
        with source.open("rb") as reader, partial.open("xb") as writer:
            for block in iter(lambda: reader.read(1024 * 1024), b""):
                writer.write(block)
            writer.flush()
            os.fsync(writer.fileno())
        os.chmod(partial, 0o600)
        if sha256(partial) != source_hash:
            raise RuntimeError("restored database checksum does not match the backup")
        verify_database(partial)
        height = latest_height(partial)
        os.replace(partial, destination)
        os.chmod(destination, 0o600)
    finally:
        partial.unlink(missing_ok=True)
    return {
        "source": str(source),
        "restored": str(destination),
        "sha256": source_hash,
        "size": destination.stat().st_size,
        "height": height,
        "mode": oct(os.stat(destination).st_mode & 0o777),
    }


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
    parser.add_argument("--restore-drill-dir", help="isolated directory for a verified restore copy")
    args = parser.parse_args()
    if args.retain < 1 or args.retain > 365:
        parser.error("retain must be between 1 and 365")
    backup_path = backup(Path(args.database), Path(args.backup_dir), args.retain)
    result = {
        "health": health(args.health_url),
        "backup": str(backup_path),
    }
    if args.restore_drill_dir:
        result["restore_drill"] = restore_drill(backup_path, Path(args.restore_drill_dir))
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
