#!/usr/bin/env python3
"""End-to-end tests for adblock.py using isolated temporary files and a local mock server."""

from __future__ import annotations

import contextlib
import http.server
import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

import adblock

CLI = Path(__file__).resolve().parent / "adblock.py"


def run_cli(args: list[str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        input=stdin_text,
        capture_output=True,
        text=True,
    )


class TestAdblockCLI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.rules = self.root / "rules.txt"
        self.allowlist = self.root / "allowlist.txt"
        self.hosts = self.root / "hosts"
        self.hosts.write_text("# user hosts\n127.0.0.1 my-local.test\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def base_flags(self) -> list[str]:
        return [
            "--rules-file",
            str(self.rules),
            "--allowlist-file",
            str(self.allowlist),
            "--hosts-file",
            str(self.hosts),
        ]

    def test_help_has_examples_everywhere(self) -> None:
        cmds = [[], ["status"], ["list"], ["add"], ["remove"], ["allow"], ["sync"], ["apply"], ["disable"]]
        for cmd in cmds:
            res = run_cli([*cmd, "--help"])
            self.assertEqual(res.returncode, 0, msg=f"cmd={cmd} stderr={res.stderr}")
            self.assertIn("Examples:", res.stdout, msg=f"missing Examples in {cmd}")

    def test_fail_fast_with_examples(self) -> None:
        for cmd, expected in [
            ("add", "add --domain"),
            ("allow", "allow --domain"),
            ("sync", "sync --preset"),
            ("apply", "--dry-run"),
        ]:
            res = run_cli([cmd, *self.base_flags()])
            self.assertEqual(res.returncode, 2, msg=f"cmd={cmd}")
            self.assertIn(expected, res.stderr, msg=f"cmd={cmd} stderr={res.stderr}")

    def test_full_lifecycle_with_allowlist(self) -> None:
        r1 = run_cli(["add", "--domain", "doubleclick.net", "--json", *self.base_flags()])
        self.assertEqual(r1.returncode, 0, r1.stderr)
        self.assertEqual(json.loads(r1.stdout)["status"], "added")

        r2 = run_cli(["add", "--domain", "doubleclick.net", "--json", *self.base_flags()])
        self.assertEqual(json.loads(r2.stdout)["status"], "unchanged")

        r3 = run_cli(
            ["add", "--stdin", "--json", *self.base_flags()],
            stdin_text="# comment\n0.0.0.0 pos.baidu.com\ngdt.qq.com\n",
        )
        self.assertEqual(json.loads(r3.stdout)["total_rules"], 3)

        # Allowlist one domain so apply skips it
        r_al = run_cli(["allow", "--domain", "gdt.qq.com", "--json", *self.base_flags()])
        self.assertEqual(r_al.returncode, 0, r_al.stderr)
        self.assertEqual(json.loads(r_al.stdout)["status"], "allowed")

        r_al_dup = run_cli(["allow", "--domain", "gdt.qq.com", "--json", *self.base_flags()])
        self.assertEqual(json.loads(r_al_dup.stdout)["status"], "unchanged")

        # Dry-run does not mutate hosts
        orig = self.hosts.read_text(encoding="utf-8")
        r_dry = run_cli(["apply", "--dry-run", "--json", *self.base_flags()])
        dry_data = json.loads(r_dry.stdout)
        self.assertEqual(dry_data["status"], "dry_run")
        self.assertEqual(dry_data["would_apply_count"], 2)
        self.assertEqual(dry_data["allowlist_skipped"], 1)
        self.assertEqual(self.hosts.read_text(encoding="utf-8"), orig)

        # Apply --yes writes only effective rules, keeps user entries, creates backup
        r_app1 = run_cli(["apply", "--yes", "--json", *self.base_flags()])
        app1 = json.loads(r_app1.stdout)
        self.assertEqual(app1["status"], "applied")
        self.assertEqual(app1["applied_count"], 2)
        self.assertTrue((self.root / "hosts.adblock.bak").exists())
        hosts_after = self.hosts.read_text(encoding="utf-8")
        self.assertIn("127.0.0.1 my-local.test", hosts_after)
        self.assertIn("0.0.0.0 doubleclick.net", hosts_after)
        self.assertNotIn("gdt.qq.com", hosts_after)

        # Second apply is idempotent
        r_app2 = run_cli(["apply", "--yes", "--json", *self.base_flags()])
        self.assertEqual(json.loads(r_app2.stdout)["status"], "unchanged")

        # Status reflects allowlist and sync state
        st = json.loads(run_cli(["status", "--json", *self.base_flags()]).stdout)
        self.assertTrue(st["applied"])
        self.assertTrue(st["in_sync"])
        self.assertEqual(st["rules_count"], 3)
        self.assertEqual(st["allowlist_count"], 1)
        self.assertEqual(st["effective_count"], 2)

        # Disable restores exact original hosts and is idempotent
        r_dis1 = run_cli(["disable", "--yes", "--json", *self.base_flags()])
        self.assertEqual(json.loads(r_dis1.stdout)["status"], "disabled")
        self.assertEqual(self.hosts.read_text(encoding="utf-8"), orig)

        r_dis2 = run_cli(["disable", "--yes", "--json", *self.base_flags()])
        self.assertEqual(json.loads(r_dis2.stdout)["status"], "unchanged")

    def test_sync_from_local_http_server(self) -> None:
        payload = (
            "# mock remote hosts list\n"
            "127.0.0.1 localhost\n"
            "0.0.0.0 tracker.example.com # inline comment\n"
            "||banner.example.org^\n"
            "plain-ads.example.net\n"
            "invalid line with spaces\n"
        ).encode("utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}/hosts.txt"

            # List presets works offline
            r_pre = run_cli(["sync", "--list-presets", "--json"])
            self.assertEqual(r_pre.returncode, 0)
            self.assertIn("stevenblack", json.loads(r_pre.stdout)["presets"])

            # Dry-run sync does not create rules.txt
            r_dry = run_cli(["sync", "--url", url, "--dry-run", "--json", *self.base_flags()])
            self.assertEqual(r_dry.returncode, 0, r_dry.stderr)
            dry = json.loads(r_dry.stdout)
            self.assertEqual(dry["status"], "dry_run")
            self.assertEqual(dry["fetched_count"], 3)
            self.assertFalse(self.rules.exists())

            # Real sync saves all 3 normalized domains and skips localhost/invalid
            r_sync = run_cli(["sync", "--url", url, "--json", *self.base_flags()])
            self.assertEqual(r_sync.returncode, 0, r_sync.stderr)
            synced = json.loads(r_sync.stdout)
            self.assertEqual(synced["status"], "synced")
            self.assertEqual(synced["total_rules"], 3)

            listed = json.loads(run_cli(["list", "--json", *self.base_flags()]).stdout)["domains"]
            self.assertEqual(
                listed,
                ["banner.example.org", "plain-ads.example.net", "tracker.example.com"],
            )

            # Second sync is idempotent
            r_sync2 = run_cli(["sync", "--url", url, "--json", *self.base_flags()])
            self.assertEqual(json.loads(r_sync2.stdout)["status"], "unchanged")
        finally:
            server.shutdown()
            server.server_close()


class TestWindowsDisable(unittest.TestCase):
    """Exercise the real CLI with a temporary hosts file. Never queue a real boot operation."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.hosts = self.root / "hosts"
        self.before = b"# keep\r\n127.0.0.1 dev.local\r\n"
        self.after = b"# also keep\n::1 localhost"
        self.block = (
            f"{adblock.BLOCK_START}\r\n0.0.0.0 ads.example.org\r\n{adblock.BLOCK_END}\r\n"
        ).encode()
        self.original = self.before + b"\r\n" + self.block + self.after
        self.hosts.write_bytes(self.original)
        self.registry = mock.MagicMock()
        self.moves = []
        self.registry.QueryValueEx.return_value = (self.moves, 7)

        def queue(src, dst):
            self.moves.extend(["\\??\\" + str(src), "!\\??\\" + str(dst)])

        for patch in [
            mock.patch.dict(sys.modules, {"winreg": self.registry}),
            mock.patch.object(adblock, "windows_system_hosts", return_value=True),
            mock.patch.object(adblock, "replace_on_reboot", side_effect=queue),
        ]:
            patch.start()
            self.addCleanup(patch.stop)
        self.lock = PermissionError("sharing violation")
        self.lock.winerror = 32

    def cli(self, cmd, *flags):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            adblock.main([cmd, *flags, "--hosts-file", str(self.hosts), "--json"])
        return json.loads(out.getvalue())

    def fails(self, *args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as raised:
            self.cli(*args)
        self.assertEqual(raised.exception.code, 1)
        return err.getvalue()

    def test_locked_then_restart(self):
        with mock.patch.object(adblock, "open_windows_hosts", side_effect=self.lock) as opened, \
                mock.patch.object(adblock.subprocess, "run") as flush:
            data = self.cli("disable", "--yes", "--flush-dns")
            self.assertEqual(data["status"], "pending_reboot")
            self.assertTrue(data["reboot_required"])
            self.assertEqual(data["removed_count"], 0)
            self.assertEqual(Path(data["backup_file"]).read_bytes(), self.original)
            self.assertEqual(self.hosts.read_bytes(), self.original)
            staged = next(self.root.glob("*.new"))
            self.assertEqual(staged.read_bytes(), self.before + self.after)
            self.assertEqual(self.cli("disable", "--yes")["status"], "pending_reboot")
            self.assertIn("Restart", self.fails("apply", "--yes"))
            opened.assert_called_once()
            adblock.replace_on_reboot.assert_called_once_with(staged, self.hosts)
            flush.assert_not_called()
        status = self.cli("status")
        self.assertEqual(status["status"], "pending_reboot")
        self.assertEqual(status["applied_count"], 1)
        staged.replace(self.hosts)
        self.moves.clear()
        status = self.cli("status")
        self.assertEqual(status["status"], "disabled")
        self.assertEqual(status["applied_count"], 0)
        self.assertEqual(self.cli("disable", "--yes")["status"], "unchanged")

    def test_dry_run_opt_out_and_access_denied(self):
        with mock.patch.object(adblock, "open_windows_hosts", side_effect=self.lock) as opened:
            self.assertEqual(self.cli("disable", "--dry-run")["status"], "dry_run")
            opened.assert_not_called()
            self.fails("disable", "--yes", "--no-reboot-fallback")
            opened.side_effect = PermissionError("access denied")
            self.assertIn("Administrator", self.fails("disable", "--yes"))
        self.assertEqual(list(self.root.iterdir()), [self.hosts])
        adblock.replace_on_reboot.assert_not_called()

    def test_registration_failure_cleans_staging(self):
        adblock.replace_on_reboot.side_effect = OSError("queue failed")
        with mock.patch.object(adblock, "open_windows_hosts", side_effect=self.lock):
            self.assertIn("queue failed", self.fails("disable", "--yes"))
        self.assertEqual(self.hosts.read_bytes(), self.original)
        self.assertFalse(list(self.root.glob("*.new")))
        self.assertEqual(self.cli("status")["status"], "applied")

    def test_changed_snapshot_and_bad_markers(self):
        self.hosts.write_bytes(self.original + b"\n# changed")
        with self.assertRaises(OSError):
            adblock.stage_disable(self.hosts, self.original, self.before + self.after)
        self.assertFalse(list(self.root.glob("*.new")))
        for data in (self.original + self.block, self.original.split(adblock.BLOCK_END.encode())[0]):
            self.hosts.write_bytes(data)
            self.assertIn("markers", self.fails("disable", "--yes"))
            self.assertEqual(self.hosts.read_bytes(), data)
        adblock.replace_on_reboot.assert_not_called()

    def test_immediate_removal_and_legacy_windows_line_endings(self):
        self.hosts.write_bytes(self.before + b"\r\n" + self.block.replace(b"\r\n", b"\r\r\n") + self.after)
        with mock.patch.object(adblock, "open_windows_hosts", side_effect=lambda path: path.open("r+b")):
            self.assertEqual(self.cli("disable", "--yes")["status"], "disabled")
        self.assertEqual(self.hosts.read_bytes(), self.before + self.after)
        adblock.replace_on_reboot.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32", "requires Windows file sharing")
    def test_native_windows_sharing_violation(self):
        # A second handle that only permits shared reads reproduces a DNS client lock.
        with adblock.open_windows_hosts(self.hosts):
            self.assertEqual(self.cli("disable", "--yes")["status"], "pending_reboot")
        adblock.replace_on_reboot.assert_called_once()
        self.moves.clear()
        self.assertEqual(self.cli("disable", "--yes")["status"], "disabled")
        self.assertEqual(self.hosts.read_bytes(), self.before + self.after)


if __name__ == "__main__":
    unittest.main(verbosity=2)
