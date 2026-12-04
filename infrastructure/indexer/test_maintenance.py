import os
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch
from pathlib import Path

from xgtx_indexer_maintenance import MAX_HEALTH_RESPONSE_BYTES, backup, health, restore_drill, sha256, verify_database


class BackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.database = self.root / "index.sqlite3"
        self.backup_dir = self.root / "backups"
        with sqlite3.connect(self.database) as connection:
            connection.execute("CREATE TABLE snapshots(height INTEGER PRIMARY KEY, tip TEXT NOT NULL)")
            connection.execute("INSERT INTO snapshots VALUES(?, ?)", (123, "a" * 64))

    def tearDown(self):
        self.temp.cleanup()

    def test_backup_is_integral_private_and_contains_data(self):
        result = backup(self.database, self.backup_dir, retain=14)

        self.assertTrue(result.is_file())
        self.assertEqual(os.stat(result).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.backup_dir).st_mode & 0o777, 0o700)
        verify_database(result)
        with sqlite3.connect(result) as connection:
            self.assertEqual(
                connection.execute("SELECT height, tip FROM snapshots").fetchone(),
                (123, "a" * 64),
            )
        self.assertEqual(list(self.backup_dir.glob("*.partial")), [])

    def test_installer_creates_private_backup_directory(self):
        installer = Path(__file__).with_name("install-production.sh").read_text(encoding="utf-8")
        self.assertIn(
            "install -d -o xgtx-indexer -g xgtx-indexer -m 0700 /var/backups/xgtx-indexer/data",
            installer,
        )

    def test_retention_keeps_requested_number(self):
        for _ in range(4):
            backup(self.database, self.backup_dir, retain=2)
        self.assertEqual(len(list(self.backup_dir.glob("index-*.sqlite3"))), 2)

    def test_rejects_invalid_retention_and_missing_database(self):
        with self.assertRaises(ValueError):
            backup(self.database, self.backup_dir, retain=0)
        with self.assertRaises(RuntimeError):
            verify_database(self.root / "missing.sqlite3")

    def test_backup_rejects_symbolic_link_database_and_directory(self):
        database_link = self.root / "database-link.sqlite3"
        database_link.symlink_to(self.database)
        with self.assertRaisesRegex(RuntimeError, "database must not be a symbolic link"):
            backup(database_link, self.backup_dir, retain=14)

        real_backup_dir = self.root / "real-backups"
        real_backup_dir.mkdir()
        backup_link = self.root / "backup-link"
        backup_link.symlink_to(real_backup_dir, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "backup directory must not be a symbolic link"):
            backup(self.database, backup_link, retain=14)
        self.assertEqual(list(real_backup_dir.iterdir()), [])

    def test_restore_drill_is_isolated_private_and_preserves_data(self):
        source = backup(self.database, self.backup_dir, retain=14)
        result = restore_drill(source, self.root / "isolated-restore")
        restored = Path(result["restored"])

        self.assertNotEqual(restored, source)
        self.assertEqual(result["sha256"], sha256(source))
        self.assertEqual(result["height"], 123)
        self.assertEqual(result["mode"], "0o600")
        self.assertEqual(os.stat(restored).st_mode & 0o777, 0o600)
        verify_database(restored)
        self.assertEqual(list(restored.parent.glob("*.partial")), [])

    def test_restore_drill_rejects_missing_snapshot_height(self):
        invalid = self.root / "valid-sqlite-wrong-schema.sqlite3"
        with sqlite3.connect(invalid) as connection:
            connection.execute("CREATE TABLE unrelated(value TEXT)")
        with self.assertRaisesRegex(RuntimeError, "snapshots table"):
            restore_drill(invalid, self.root / "restore-invalid")
        self.assertEqual(list((self.root / "restore-invalid").glob("*.sqlite3")), [])

    def test_restore_drill_rejects_symbolic_link_paths(self):
        source = backup(self.database, self.backup_dir, retain=14)
        source_link = self.root / "backup-link.sqlite3"
        source_link.symlink_to(source)
        with self.assertRaisesRegex(RuntimeError, "source must not be a symbolic link"):
            restore_drill(source_link, self.root / "restore-source-link")

        real_restore = self.root / "real-restore"
        real_restore.mkdir()
        restore_link = self.root / "restore-link"
        restore_link.symlink_to(real_restore, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "directory must not be a symbolic link"):
            restore_drill(source, restore_link)
        self.assertEqual(list(real_restore.iterdir()), [])

    @patch("xgtx_indexer_maintenance.urllib.request.urlopen")
    def test_health_rejects_boolean_height_and_non_object_json(self, urlopen):
        response = MagicMock()
        response.status = 200
        urlopen.return_value.__enter__.return_value = response
        response.read.return_value = b'{"ok":true,"latest_height":true}'
        with self.assertRaisesRegex(RuntimeError, "response is invalid"):
            health("http://127.0.0.1/health")
        response.read.return_value = b'[]'
        with self.assertRaisesRegex(RuntimeError, "response is invalid"):
            health("http://127.0.0.1/health")

    @patch("xgtx_indexer_maintenance.urllib.request.urlopen")
    def test_health_response_is_bounded(self, urlopen):
        response = MagicMock()
        response.status = 200
        response.read.return_value = b"x" * (MAX_HEALTH_RESPONSE_BYTES + 1)
        urlopen.return_value.__enter__.return_value = response
        with self.assertRaisesRegex(RuntimeError, "exceeded 64 KiB"):
            health("http://127.0.0.1/health")
        response.read.assert_called_once_with(MAX_HEALTH_RESPONSE_BYTES + 1)


if __name__ == "__main__":
    unittest.main()
