import unittest
from unittest.mock import patch

from capture_build_environment import capture


class CaptureBuildEnvironmentTests(unittest.TestCase):
    @patch("capture_build_environment.command_output")
    def test_captures_sorted_package_and_tool_inventory(self, output):
        output.side_effect = [
            "zlib1g:amd64\t1.3\nbase-files\t13",
            "cmake version 3.30.0",
            "gcc (Ubuntu) 14.2.0",
            "git version 2.45.2",
        ]
        result = capture("a" * 40)
        self.assertEqual(result["commit"], "a" * 40)
        self.assertEqual(
            result["installed_debian_packages"],
            [{"name": "base-files", "version": "13"}, {"name": "zlib1g:amd64", "version": "1.3"}],
        )
        self.assertEqual(result["tools"]["cmake"], "cmake version 3.30.0")

    def test_rejects_noncanonical_commit(self):
        with self.assertRaises(ValueError):
            capture("abc")


if __name__ == "__main__":
    unittest.main()
