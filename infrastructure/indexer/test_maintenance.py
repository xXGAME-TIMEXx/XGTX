import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from xgtx_indexer_maintenance import backup, verify_database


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
        verify_database(result)
        with sqlite3.connect(result) as connection:
            self.assertEqual(
                connection.execute("SELECT height, tip FROM snapshots").fetchone(),
                (123, "a" * 64),
            )
        self.assertEqual(list(self.backup_dir.glob("*.partial")), [])

    def test_retention_keeps_requested_number(self):
        for _ in range(4):
            backup(self.database, self.backup_dir, retain=2)
        self.assertEqual(len(list(self.backup_dir.glob("index-*.sqlite3"))), 2)

    def test_rejects_invalid_retention_and_missing_database(self):
        with self.assertRaises(ValueError):
            backup(self.database, self.backup_dir, retain=0)
        with self.assertRaises(RuntimeError):
            verify_database(self.root / "missing.sqlite3")


if __name__ == "__main__":
    unittest.main()
