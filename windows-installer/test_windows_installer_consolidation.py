import pathlib
import subprocess
import unittest


ROOT = pathlib.Path(__file__).resolve().parent


class ConsolidatedWindowsInstallerTests(unittest.TestCase):
    def test_shell_launchers_parse(self):
        for name in ("install-xgtx-wsl.sh", "first-run.sh", "xgtx-chain-launch.sh"):
            subprocess.run(["bash", "-n", str(ROOT / name)], check=True)

    def test_installer_creates_one_primary_xgtx_shortcut(self):
        text = (ROOT / "Install-XGTX.ps1").read_text(encoding="utf-8")
        self.assertIn("New-Shortcut 'XGTX Chain'", text)
        self.assertNotIn("New-Shortcut 'XGTX 1 - Start Node'", text)
        self.assertNotIn("New-Shortcut 'XGTX 2 - Open Wallet'", text)
        self.assertNotIn("New-Shortcut 'XGTX 3 - Open Interface'", text)

    def test_icon_is_multiresolution_windows_icon(self):
        icon = (ROOT / "XGTX-Chain.ico").read_bytes()
        self.assertGreater(len(icon), 1024)
        self.assertEqual(icon[:4], b"\x00\x00\x01\x00")
        self.assertGreaterEqual(int.from_bytes(icon[4:6], "little"), 3)

    def test_required_payloads_are_packaged(self):
        text = (ROOT / "Install-XGTX.ps1").read_text(encoding="utf-8")
        for name in ("xgtx-chain-launch.sh", "XGTX-Chain.ico"):
            self.assertIn(f"'{name}'", text)


if __name__ == "__main__":
    unittest.main()
