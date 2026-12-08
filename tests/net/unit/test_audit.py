"""legatto-audit: append, verify, tamper detection, concurrency (CONTRACT §4.2, §6 net)."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import pwd
import subprocess
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

from harness import ToolTestCase

ACTOR = json.dumps({"kind": "system", "id": "legatto-test"})
LOG = "var/log/legatto/audit.log"


def vendor_uid() -> str:
    """uid of v-jan; the test container is throw-away (same account as in test_breakglass)."""
    subprocess.run(["groupadd", "-f", "legatto-ops"], check=True)
    if subprocess.run(["id", "v-jan"], capture_output=True).returncode != 0:
        subprocess.run(["useradd", "-M", "-G", "legatto-ops", "v-jan"], check=True)
    return str(pwd.getpwnam("v-jan").pw_uid)


def sudo_record(uid: str, message: str, exe: str | None = "/usr/bin/sudo", comm: str = "sudo") -> dict:
    """A journald record as Ubuntu 24.04 stores a sudo 1.9.15 syslog line: _UID is the real uid of
    the invoking user (not 0), _EXE/_COMM come from /proc and are missing when the sender is gone."""
    record = {"_TRANSPORT": "syslog", "_UID": uid, "_GID": uid, "_COMM": comm, "SYSLOG_IDENTIFIER": "sudo",
              "MESSAGE": message}
    if exe is not None:
        record["_EXE"] = exe
    return record


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class AuditTest(ToolTestCase):
    with_policy_inputs = False

    def append(self, n: int = 1, event: str = "fw.apply", params: dict | None = None) -> list:
        results = []
        for i in range(n):
            proc = self.run_tool("legatto-audit", "append", "--cat", event.split(".")[0], "--event", event,
                                 "--actor", ACTOR, "--params", json.dumps(params or {"i": i}))
            self.assert_ok(proc)
            results.append(json.loads(proc.stdout))
        return results

    def lines(self) -> list:
        with open(self.path(LOG), "rb") as fh:
            return fh.read().splitlines(keepends=True)

    def write_lines(self, lines: list) -> None:
        with open(self.path(LOG), "wb") as fh:
            fh.writelines(lines)

    def verify(self) -> tuple:
        proc = self.run_tool("legatto-audit", "verify", "--json")
        return proc.returncode, json.loads(proc.stdout)

    def test_append_builds_chain_with_contract_hash(self) -> None:
        out = self.append(3)
        self.assertEqual([o["seq"] for o in out], [1, 2, 3])
        entries = self.audit_entries()
        self.assertEqual(entries[0]["prev"], "0" * 64)
        for prev, entry in zip([None] + entries, entries):
            self.assertEqual(list(sorted(entry)), sorted(
                ["seq", "ts", "host", "cat", "event", "actor", "node", "params", "prev", "hash"]))
            body = {k: v for k, v in entry.items() if k != "hash"}
            self.assertEqual(entry["hash"], hashlib.sha256(canonical(body)).hexdigest())
            if prev:
                self.assertEqual(entry["prev"], prev["hash"])
            self.assertEqual(entry["host"], "testoffice")
            self.assertRegex(entry["ts"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(out[-1]["hash"], entries[-1]["hash"])

    def test_verify_ok_writes_status(self) -> None:
        self.append(5)
        code, result = self.verify()
        self.assertEqual(code, 0)
        self.assertTrue(result["ok"])
        self.assertEqual(result["last_seq"], 5)
        status = self.read("var/lib/legatto/status/audit.json")
        self.assertEqual((status["component"], status["seq"], status["chain_ok"], status["ok"]),
                         ("audit", 5, True, True))
        self.assertEqual(status["head"], self.audit_entries()[-1]["hash"])
        head = json.loads(self.run_tool("legatto-audit", "head", "--json").stdout)
        self.assertEqual(head, {"seq": 5, "hash": status["head"]})

    def test_modification_detected(self) -> None:
        self.append(4)
        lines = self.lines()
        entry = json.loads(lines[1])
        entry["params"] = {"i": 99}
        lines[1] = canonical(entry) + b"\n"
        self.write_lines(lines)
        code, result = self.verify()
        self.assertEqual(code, 30)
        self.assertIn("hash mismatch", json.dumps(result["errors"]))

    def test_modification_with_recomputed_hash_detected(self) -> None:
        self.append(4)
        lines = self.lines()
        entry = json.loads(lines[1])
        entry["params"] = {"i": 99}
        entry["hash"] = hashlib.sha256(canonical({k: v for k, v in entry.items() if k != "hash"})).hexdigest()
        lines[1] = canonical(entry) + b"\n"
        self.write_lines(lines)
        code, result = self.verify()
        self.assertEqual(code, 30)
        self.assertIn("prev does not match", json.dumps(result["errors"]))

    def test_deletion_detected(self) -> None:
        self.append(5)
        lines = self.lines()
        del lines[2]
        self.write_lines(lines)
        code, result = self.verify()
        self.assertEqual(code, 30)
        self.assertIn("seq gap", json.dumps(result["errors"]))

    def test_swap_detected(self) -> None:
        self.append(5)
        lines = self.lines()
        lines[1], lines[2] = lines[2], lines[1]
        self.write_lines(lines)
        code, _ = self.verify()
        self.assertEqual(code, 30)

    def test_tail_truncation_detected_against_anchor(self) -> None:
        self.append(5)
        self.assertEqual(self.verify()[0], 0)
        self.write_lines(self.lines()[:-2])
        code, result = self.verify()
        self.assertEqual(code, 30)
        self.assertIn("entries removed", json.dumps(result["errors"]))
        # the broken run must not move the anchor: still broken next time
        self.assertEqual(self.verify()[0], 30)
        self.assertFalse(self.read("var/lib/legatto/status/audit.json")["chain_ok"])

    def test_rewrite_from_scratch_detected_against_anchor(self) -> None:
        self.append(3)
        self.assertEqual(self.verify()[0], 0)
        os.unlink(self.path(LOG))
        self.append(3, params={"forged": True})
        code, result = self.verify()
        self.assertEqual(code, 30)
        self.assertIn("chain rewritten", json.dumps(result["errors"]))

    def test_torn_write_refused(self) -> None:
        self.append(2)
        with open(self.path(LOG), "ab") as fh:
            fh.write(b'{"seq":3,')
        proc = self.run_tool("legatto-audit", "append", "--cat", "fw", "--event", "fw.apply", "--actor", ACTOR,
                             "--params", "{}")
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(self.verify()[0], 30)

    def test_parallel_appends_are_serialised(self) -> None:
        def worker(i: int) -> list:
            return [self.run_tool("legatto-audit", "append", "--cat", "ssh", "--event", "ssh.login", "--actor",
                                  ACTOR, "--params", json.dumps({"w": i, "n": n})).returncode for n in range(10)]

        with ThreadPoolExecutor(max_workers=8) as pool:
            codes = [c for result in pool.map(worker, range(8)) for c in result]
        self.assertEqual(set(codes), {0})
        code, result = self.verify()
        self.assertEqual(code, 0, result)
        self.assertEqual(result["entries"], 80)
        self.assertEqual([e["seq"] for e in self.audit_entries()], list(range(1, 81)))

    def test_lock_busy_exit_3(self) -> None:
        self.append(1)
        with open(self.path(LOG) + ".lock", "w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            start = time.monotonic()
            proc = self.run_tool("legatto-audit", "append", "--cat", "fw", "--event", "fw.apply", "--actor", ACTOR,
                                 "--params", "{}")
            elapsed = time.monotonic() - start
        self.assertEqual(proc.returncode, 3)
        self.assertGreaterEqual(elapsed, 9.5)

    def test_argument_validation(self) -> None:
        cases = [
            ("--cat", "nope", "--event", "nope.x", "--actor", ACTOR, "--params", "{}"),
            ("--cat", "fw", "--event", "ssh.login", "--actor", ACTOR, "--params", "{}"),
            ("--cat", "fw", "--event", "fw.apply", "--actor", "{}", "--params", "{}"),
            ("--cat", "fw", "--event", "fw.apply", "--actor", json.dumps({"kind": "vendor", "id": "jan"}),
             "--params", "{}"),
            ("--cat", "fw", "--event", "fw.apply", "--actor", ACTOR, "--params", "[]"),
            ("--cat", "device", "--event", "device.enroll", "--actor", ACTOR, "--params",
             json.dumps({"preauth_key": "x"})),
            ("--cat", "console", "--event", "console.login", "--actor", ACTOR, "--params",
             json.dumps({"auth": {"totp": "123456"}})),
        ]
        for args in cases:
            with self.subTest(args=args):
                self.assertEqual(self.run_tool("legatto-audit", "append", *args).returncode, 2)
        self.assertFalse(os.path.exists(self.path(LOG)))

    def test_ssh_follow_parses_sshd_and_sudo(self) -> None:
        journal = [
            {"_SYSTEMD_UNIT": "ssh.service", "SYSLOG_IDENTIFIER": "sshd",
             "MESSAGE": "Accepted publickey for v-jan from 100.64.0.4 port 51234 ssh2: SK-ED25519 "
                        "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"},
            sudo_record(vendor_uid(),
                        "   v-jan : PWD=/home/v-jan ; USER=root ; COMMAND=/usr/bin/systemctl status headscale"),
            {"_SYSTEMD_UNIT": "ssh.service", "SYSLOG_IDENTIFIER": "sshd",
             "MESSAGE": "Failed publickey for v-ola from 100.64.0.9 port 40000 ssh2: ED25519 SHA256:zz"},
            {"_SYSTEMD_UNIT": "ssh.service", "SYSLOG_IDENTIFIER": "sshd",
             "MESSAGE": "Disconnected from user v-jan 100.64.0.4 port 51234"},
        ]
        self.set_fake({"journal": journal})
        proc = self.run_tool("legatto-audit", "ssh-follow")
        self.assert_ok(proc)
        entries = self.audit_entries()
        self.assertEqual([e["event"] for e in entries], ["ssh.login", "sudo.command", "ssh.fail", "ssh.logout"])
        login = entries[0]
        self.assertEqual(login["actor"], {"kind": "vendor", "id": "v-jan"})
        self.assertEqual(login["node"], "fake-node")
        self.assertTrue(login["params"]["key_fp"].startswith("SHA256:"))
        self.assertEqual(entries[1]["params"]["command"], "/usr/bin/systemctl status headscale")
        self.assertTrue(os.path.exists(self.path("var/lib/legatto/audit")))

    def test_ssh_follow_takes_sudo_lines_only_from_the_named_users_sudo(self) -> None:
        # SYSLOG_IDENTIFIER and MESSAGE are chosen by the sender; _UID comes from the socket credentials.
        uid = vendor_uid()
        forged = " v-jan : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/forged"
        nobody = str(pwd.getpwnam("nobody").pw_uid)
        journal = [
            sudo_record(nobody, forged, exe=None, comm="logger"),  # `logger -t sudo` from a service account
            sudo_record(nobody, forged),  # same sender, exec'd sudo before journald read /proc
            sudo_record(uid, forged, exe="/usr/bin/logger", comm="logger"),  # the vendor's own non-sudo process
            {k: v for k, v in sudo_record(uid, forged).items() if k != "_UID"},
            sudo_record("0", "    root : PWD=/ ; USER=root ; COMMAND=/usr/bin/true"),
            sudo_record(uid, "   v-jan : command not allowed ; PWD=/ ; USER=root ; COMMAND=/usr/bin/whoami",
                        exe=None),  # a denied sudo exits before journald reads _EXE
        ]
        self.set_fake({"journal": journal})
        proc = self.run_tool("legatto-audit", "ssh-follow")
        self.assert_ok(proc)
        entries = self.audit_entries()
        self.assertEqual([(e["actor"], e["params"]["command"]) for e in entries], [
            ({"kind": "system", "id": "sshd", "user": "root"}, "/usr/bin/true"),
            ({"kind": "vendor", "id": "v-jan"}, "/usr/bin/whoami"),
        ])
        self.assertEqual(entries[1]["params"]["denied"], "command not allowed")
        self.assertIn("not sent by sudo of", proc.stderr)

    def test_ssh_follow_takes_sshd_lines_only_from_ssh_service(self) -> None:
        # journalctl also selects SYSLOG_IDENTIFIER=sudo, which any local sender may set; only the
        # trusted _SYSTEMD_UNIT field (journald, from the sender's cgroup) proves the line is sshd's.
        # Measured on Ubuntu 24.04 with systemd: sshd logs from ssh.service (socket-activated), and
        # `logger --journald` with two SYSLOG_IDENTIFIER values is stored as a JSON array.
        nobody = str(pwd.getpwnam("nobody").pw_uid)
        accepted = ("Accepted publickey for v-jan from 100.64.0.4 port 51234 ssh2: SK-ED25519 "
                    "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG")
        journal = [
            {"_SYSTEMD_UNIT": "init.scope", "_UID": nobody, "_COMM": "logger", "_EXE": "/usr/bin/logger",
             "SYSLOG_IDENTIFIER": ["sudo", "x"], "MESSAGE": accepted},
            {"_SYSTEMD_UNIT": "legatto-app.service", "_UID": nobody, "SYSLOG_IDENTIFIER": "sshd",
             "MESSAGE": "Disconnected from user v-jan 100.64.0.4 port 51234"},
            {"_UID": nobody, "SYSLOG_IDENTIFIER": "sshd",
             "MESSAGE": "Invalid user x from 100.64.0.4 port 51234"},
            {"_SYSTEMD_UNIT": "ssh.service", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": accepted},
        ]
        self.set_fake({"journal": journal})
        proc = self.run_tool("legatto-audit", "ssh-follow")
        self.assert_ok(proc)
        self.assertEqual([e["event"] for e in self.audit_entries()], ["ssh.login"])

    def test_ssh_follow_skips_records_with_several_message_values(self) -> None:
        # Measured on Ubuntu 24.04: MESSAGE sent three times by one sender → ["a", "b", [255, 254, 0]].
        uid = vendor_uid()
        journal = [
            sudo_record(uid, ["   v-jan : PWD=/ ; USER=root ; COMMAND=/usr/bin/a", "b"]),
            {"_SYSTEMD_UNIT": "ssh.service", "SYSLOG_IDENTIFIER": "sshd",
             "MESSAGE": ["Disconnected from user v-jan 100.64.0.4 port 51234", [255, 254, 0]]},
            {"_SYSTEMD_UNIT": "ssh.service", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": [300]},
            sudo_record(uid, list(b"   v-jan : PWD=/ ; USER=root ; COMMAND=/usr/bin/\xff")),
            {"_SYSTEMD_UNIT": "ssh.service", "SYSLOG_IDENTIFIER": "sshd",
             "MESSAGE": "Disconnected from user v-jan 100.64.0.4 port 51234"},
        ]
        self.set_fake({"journal": journal})
        proc = self.run_tool("legatto-audit", "ssh-follow")
        self.assert_ok(proc)
        entries = self.audit_entries()
        self.assertEqual([e["event"] for e in entries], ["sudo.command", "ssh.logout"])
        self.assertEqual(entries[0]["params"]["command"], "/usr/bin/\ufffd")


if __name__ == "__main__":
    unittest.main()
