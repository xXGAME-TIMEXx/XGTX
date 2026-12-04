#!/usr/bin/env python3
"""Regression checks for the production indexer systemd sandboxes."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent
SERVICES = {
    "indexer": (ROOT / "xgtx-indexer.service").read_text(encoding="utf-8"),
    "maintenance": (ROOT / "xgtx-indexer-maintenance.service").read_text(encoding="utf-8"),
}
REQUIRED = (
    "NoNewPrivileges=true",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "PrivateDevices=true",
    "PrivateTmp=true",
    "ProtectClock=true",
    "ProtectControlGroups=true",
    "ProtectHome=true",
    "ProtectHostname=true",
    "ProtectKernelLogs=true",
    "ProtectKernelModules=true",
    "ProtectKernelTunables=true",
    "ProtectSystem=strict",
    "RemoveIPC=true",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
    "RestrictNamespaces=true",
    "RestrictRealtime=true",
    "RestrictSUIDSGID=true",
    "LockPersonality=true",
    "SystemCallArchitectures=native",
    "UMask=0077",
)


class SystemdSandboxTests(unittest.TestCase):
    def test_services_run_as_unprivileged_account(self):
        for name, service in SERVICES.items():
            with self.subTest(service=name):
                self.assertIn("User=xgtx-indexer", service)
                self.assertIn("Group=xgtx-indexer", service)

    def test_services_keep_required_sandbox_directives(self):
        for name, service in SERVICES.items():
            for directive in REQUIRED:
                with self.subTest(service=name, directive=directive):
                    self.assertIn(directive + "\n", service)

    def test_write_access_is_narrow(self):
        self.assertIn("ReadWritePaths=/var/lib/xgtx-indexer\n", SERVICES["indexer"])
        self.assertNotIn("/var/backups/xgtx-indexer", SERVICES["indexer"])
        self.assertIn("ReadWritePaths=/var/backups/xgtx-indexer\n", SERVICES["maintenance"])
        self.assertNotIn("ReadWritePaths=/var/lib/xgtx-indexer", SERVICES["maintenance"])


if __name__ == "__main__":
    unittest.main()
