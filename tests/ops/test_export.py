"""tests/ops: legatto-export start -> run -> prune (inside the tests/ops image).

Covers CONTRACT §4.6 `legatto-export`: refusal while an export runs (20) and
in black box mode (21), missing database and too little disk space (4), the
ready result.json shape, file mode and group, the round trip of the archive
with the passphrase (pg_dump + globals + Storage files with xattrs + README +
manifest with matching sha256), the passphrase only in result.json (never in
status, audit or stderr), failures (pg_dump error, SIGTERM mid-dump) leaving
a failed result.json and no partial file, stale running exports, and the
600 s prune TTL. docker and systemctl are stand-ins; age is the pinned binary
at legatto_paths.age (the ephemeral dump recipient is post-quantum; Ubuntu's
age 1.1 there is refused), and the archive is read back with Ubuntu's age 1.1
(passphrase files open with any age).
"""

from __future__ import annotations

import fcntl
import grp
import hashlib
import io
import json
import os
import secrets
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(__file__))
from contract_util import APT_AGE, age_decrypt  # noqa: E402

REPO = Path(os.environ.get("REPO", Path(__file__).resolve().parents[2]))
SBIN = REPO / "sbin"
TOOL = SBIN / "legatto-export"
AGE = "/opt/legatto/sbin/age"  # versions.yml legatto_host_binaries.age (tests/ops/Dockerfile)
SLUG = "biuro-testowe"
ACTOR = json.dumps({"kind": "office-admin", "id": "anna", "ip": "100.64.0.7"})
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
# Fake custom-format dump with throw-away content (no literal data in the repository).
DUMP = b"PGDMP" + secrets.token_bytes(3 * 1024 * 1024 + 17)
GLOBALS = b"CREATE ROLE anon;\nCREATE ROLE authenticated;\n"


def new_id(offset_ms: int = 0) -> str:
    value = (int(time.time() * 1000 + offset_ms) << 80) | int.from_bytes(secrets.token_bytes(10), "big")
    return "".join(CROCKFORD[(value >> (5 * i)) & 31] for i in reversed(range(26)))


def ts(delta_seconds: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=delta_seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def ensure_groups() -> bool:
    """Real legatto-console/legatto-status groups when the test runs as root (the image), so chown is checked."""
    if os.geteuid() != 0:
        return False
    for name in ("legatto-console", "legatto-status"):
        try:
            grp.getgrnam(name)
        except KeyError:
            subprocess.run(["groupadd", "-r", name], check=True)
    return True


class Sandbox:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root = base / "root"
        self.state = base / "state"
        self.bin = base / "bin"
        self.storage = base / "volumes/legatto_storage-data/_data"
        for d in ("etc/legatto", "var/lib/legatto/status", "usr/local/sbin", "opt/legatto/share/recovery-pack",
                  "opt/legatto/sbin", "run"):
            (self.root / d).mkdir(parents=True)
        for d in (self.state, self.bin, self.storage):
            d.mkdir(parents=True)
        self.install_age(AGE)
        (self.root / "opt/legatto/sbin/age-keygen").symlink_to(AGE + "-keygen")
        (self.root / "opt/legatto/share/recovery-pack/eff_large_wordlist.txt").write_bytes(
            (SBIN / "eff_large_wordlist.txt").read_bytes())
        (self.root / "etc/legatto/office.env").write_text(f"LEGATTO_SLUG={SLUG}\nLEGATTO_ENV=test\n")
        (self.state / "dump.bin").write_bytes(DUMP)
        (self.state / "globals.sql").write_bytes(GLOBALS)
        self.calls = base / "calls"
        self.files = {
            "stub/dokumenty/umowa-kowalski.pdf/0b6a1f0e-0d7c-4f1e-9a51-6c1e0a1e2b3c": secrets.token_bytes(70000),
            "stub/dokumenty/pusty.txt/7f1c2d3e-0000-4000-8000-000000000001": b"",
            "stub/zdjecia/a b ż.jpg/1d2e3f40-1111-4111-8111-111111111111": secrets.token_bytes(1234),
        }
        for rel, data in self.files.items():
            p = self.storage / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        self.xattr = None
        target = self.storage / next(iter(self.files))
        try:
            os.setxattr(target, "user.supabase.content-type", b"application/pdf")
            self.xattr = "application/pdf"
        except OSError:
            pass
        (self.storage / "stub/link").symlink_to("/etc/passwd")
        self._script("docker", f"""
state={self.state}
echo "docker $*" >> {self.calls}
case "$1" in
inspect) [ -f "$state/db-down" ] && {{ echo false; exit 0; }}; echo true ;;
volume) [ "$5" = legatto_storage-data ] || exit 1; echo {self.storage} ;;
exec)
  case "$3" in
  psql) cat "$state/db-size" 2>/dev/null || echo 1048576 ;;
  pg_dump) cat "$state/dump.bin"
           [ -f "$state/dump-hang" ] && exec sleep 60
           exit "$(cat "$state/dump-rc" 2>/dev/null || echo 0)" ;;
  pg_dumpall) cat "$state/globals.sql" ;;
  *) exit 99 ;;
  esac ;;
*) exit 99 ;;
esac
""")
        self._script("systemctl", f'echo "systemctl $*" >> {self.calls}\n')
        audit = self.root / "usr/local/sbin/legatto-audit"
        audit.write_text(f'#!/bin/sh\necho "audit $*" >> {self.calls}\necho \'{{"seq":7,"hash":"00"}}\'\n')
        audit.chmod(0o755)

    def install_age(self, target: str | None) -> None:
        """legatto_paths.age under the sandbox root: a link to `target`, or absent."""
        link = self.root / "opt/legatto/sbin/age"
        if link.is_symlink() or link.exists():
            link.unlink()
        if target is not None:
            link.symlink_to(target)

    def _script(self, name: str, body: str) -> None:
        p = self.bin / name
        p.write_text("#!/bin/sh\n" + body)
        p.chmod(0o755)

    def env(self) -> dict:
        return {"PATH": f"{self.bin}:/usr/bin:/bin", "LEGATTO_ROOT": str(self.root)}

    def run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(TOOL), *args], capture_output=True, text=True, env=self.env(),
                              timeout=300)

    def start(self, export_id: str) -> subprocess.CompletedProcess:
        return self.run("start", "--id", export_id, "--actor", ACTOR, "--json")

    def export_dir(self, export_id: str) -> Path:
        return self.root / "var/lib/legatto/export" / export_id

    def result(self, export_id: str) -> dict:
        return json.loads((self.export_dir(export_id) / "result.json").read_text())

    def status(self) -> dict:
        return json.loads((self.root / "var/lib/legatto/status/export.json").read_text())

    def put_result(self, export_id: str, doc: dict) -> None:
        d = self.export_dir(export_id)
        d.mkdir(parents=True, exist_ok=True)
        (d / "result.json").write_text(json.dumps(dict(doc, id=export_id, v=1)))

    def calls_text(self) -> str:
        return self.calls.read_text() if self.calls.exists() else ""


class ExportReady(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.groups = ensure_groups()
        cls.box = Sandbox()
        cls.id = new_id()
        cls.start = cls.box.start(cls.id)
        assert cls.start.returncode == 0, cls.start.stderr
        cls.running = cls.box.result(cls.id)
        cls.status_running = cls.box.status()
        cls.proc = cls.box.run("run", "--id", cls.id, "--json")
        assert cls.proc.returncode == 0, cls.proc.stderr
        cls.res = cls.box.result(cls.id)
        cls.archive = cls.box.export_dir(cls.id) / cls.res["file"]
        rc, cls.plain = age_decrypt(APT_AGE, cls.archive, cls.res["password"])
        assert rc == 0, rc
        cls.words = {line.split("\t")[1] for line in (SBIN / "eff_large_wordlist.txt").read_text().splitlines()}

    @classmethod
    def tearDownClass(cls) -> None:
        cls.box.tmp.cleanup()

    def members(self) -> dict[str, tuple[tarfile.TarInfo, bytes]]:
        out = {}
        with tarfile.open(fileobj=io.BytesIO(self.plain), mode="r:") as tar:
            for info in tar.getmembers():
                f = tar.extractfile(info)
                out[info.name] = (info, f.read() if f else b"")
        return out

    def test_start_output_and_unit(self) -> None:
        out = json.loads(self.start.stdout)
        self.assertEqual(set(out), {"id", "state", "message"})
        self.assertEqual((out["id"], out["state"]), (self.id, "running"))
        self.assertEqual(set(self.running), {"v", "id", "state", "started_at"})
        self.assertEqual(self.running["state"], "running")
        self.assertEqual(self.status_running["state"], "running")
        self.assertIn(f"systemctl start --no-block legatto-export@{self.id}.service", self.box.calls_text())

    def test_ready_result_shape(self) -> None:
        r = self.res
        self.assertEqual(set(r), {"v", "id", "state", "started_at", "finished_at", "file", "bytes", "sha256",
                                  "password"})
        self.assertEqual((r["v"], r["id"], r["state"]), (1, self.id, "ready"))
        self.assertEqual(r["started_at"], self.running["started_at"])
        self.assertRegex(r["file"], rf"^legatto-eksport-{SLUG}-[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}\.tar\.age$")
        self.assertEqual(r["file"][-18:-8], r["started_at"][:10])
        self.assertEqual(r["bytes"], self.archive.stat().st_size)
        self.assertEqual(r["sha256"], hashlib.sha256(self.archive.read_bytes()).hexdigest())
        words = r["password"].split(" ")
        self.assertEqual(len(words), 10)
        self.assertLessEqual(set(words), self.words)
        self.assertTrue(self.archive.read_bytes().startswith(b"age-encryption.org/v1\n-> scrypt "))
        out = json.loads(self.proc.stdout)
        self.assertNotIn("password", out)
        self.assertEqual(out["state"], "ready")

    def test_modes_and_group(self) -> None:
        d = self.box.export_dir(self.id)
        self.assertEqual(sorted(p.name for p in d.iterdir()), sorted(["result.json", self.res["file"]]))
        self.assertEqual(stat.S_IMODE(d.stat().st_mode), 0o750)
        self.assertEqual(stat.S_IMODE(d.parent.stat().st_mode), 0o750)
        self.assertEqual(stat.S_IMODE(self.archive.stat().st_mode), 0o640)
        self.assertEqual(stat.S_IMODE((d / "result.json").stat().st_mode), 0o640)
        status_file = self.box.root / "var/lib/legatto/status/export.json"
        self.assertEqual(stat.S_IMODE(status_file.stat().st_mode), 0o640)
        if self.groups:
            console = grp.getgrnam("legatto-console").gr_gid
            for p in (d.parent, d, self.archive, d / "result.json"):
                self.assertEqual((p.stat().st_uid, p.stat().st_gid), (0, console), p)
            self.assertEqual(status_file.stat().st_gid, grp.getgrnam("legatto-status").gr_gid)

    def test_round_trip_contents(self) -> None:
        members = self.members()
        storage = {f"storage/{rel}": data for rel, data in self.box.files.items()}
        self.assertEqual(set(members), {"README.txt", "db/globals.sql", "db/postgres.dump", "manifest.json"}
                         | set(storage))
        self.assertEqual(members["db/postgres.dump"][1], DUMP)
        self.assertEqual(members["db/globals.sql"][1], GLOBALS)
        for name, data in storage.items():
            self.assertEqual(members[name][1], data, name)
        readme = members["README.txt"][1].decode("utf-8")
        self.assertIn(f"age -d -o eksport.tar {self.res['file']}", readme)
        self.assertIn("pg_restore", readme)
        self.assertIn("dostawca", readme)
        manifest = json.loads(members["manifest.json"][1])
        self.assertEqual((manifest["v"], manifest["id"], manifest["slug"]), (1, self.id, SLUG))
        self.assertEqual(manifest["storage"]["files"], len(storage))
        listed = {e["name"]: e for e in manifest["files"]}
        self.assertEqual(set(listed), set(members) - {"manifest.json"})
        for name, entry in listed.items():
            self.assertEqual(entry["sha256"], hashlib.sha256(members[name][1]).hexdigest(), name)
            self.assertEqual(entry["bytes"], len(members[name][1]), name)
        self.assertFalse(any("link" in n for n in members), "symlinks in the volume are not followed")
        if self.box.xattr:
            first = f"storage/{next(iter(self.box.files))}"
            self.assertEqual(members[first][0].pax_headers.get("SCHILY.xattr.user.supabase.content-type"),
                             self.box.xattr)

    def test_passphrase_only_in_result(self) -> None:
        phrase = self.res["password"]
        for text in (self.start.stdout, self.start.stderr, self.proc.stdout, self.proc.stderr,
                     self.box.calls_text(), json.dumps(self.box.status())):
            self.assertNotIn(phrase, text)
        for word in phrase.split(" ")[:3]:
            self.assertNotIn(f" {word} ", self.box.calls_text())

    def test_status_and_audit(self) -> None:
        st = self.box.status()
        self.assertEqual(set(st), {"v", "component", "ts", "ok", "state", "id", "started_at", "finished_at", "bytes"})
        self.assertEqual((st["component"], st["state"], st["id"], st["ok"], st["bytes"]),
                         ("export", "ready", self.id, True, self.res["bytes"]))
        calls = [line for line in self.box.calls_text().splitlines() if line.startswith("audit ")]
        self.assertEqual(len(calls), 2)
        for line in calls:
            self.assertIn("--cat backup --event backup.export", line)
            self.assertIn('"id":"anna"', line)
        self.assertIn('"result":"start"', calls[0])
        self.assertIn('"result":"ready"', calls[1])
        self.assertIn(self.res["sha256"], calls[1])
        self.assertIn(f'"bytes":{self.res["bytes"]}', calls[1])

    def test_no_plaintext_written(self) -> None:
        # Only the ciphertext and result.json exist; the ciphertext does not contain the dump or Storage bytes.
        raw = self.archive.read_bytes()
        self.assertNotIn(DUMP[:4096], raw)
        self.assertNotIn(next(iter(self.box.files.values()))[:4096], raw)

    def test_wrong_passphrase_fails(self) -> None:
        words = self.res["password"].split(" ")
        rc, out = age_decrypt(APT_AGE, self.archive, " ".join(words[1:] + words[:1]), timeout=120)
        self.assertNotEqual(rc, 0)
        self.assertEqual(out, b"")


class ExportRefusals(unittest.TestCase):
    def setUp(self) -> None:
        ensure_groups()
        self.box = Sandbox()
        self.addCleanup(self.box.tmp.cleanup)

    def assert_refused(self, proc: subprocess.CompletedProcess, code: int, error: str) -> None:
        self.assertEqual(proc.returncode, code, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["error"], error)
        self.assertTrue(out["message"])
        self.assertNotIn("systemctl start", self.box.calls_text())

    def test_refuse_while_run_holds_the_lock(self) -> None:
        (self.box.root / "run/legatto").mkdir(parents=True, exist_ok=True)
        lock = open(self.box.root / "run/legatto/export-run.lock", "a")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            self.assert_refused(self.box.start(new_id()), 20, "running")
        finally:
            lock.close()

    def test_refuse_while_a_fresh_export_is_starting(self) -> None:
        other = new_id(-1000)
        self.box.put_result(other, {"state": "running", "started_at": ts(-5)})
        self.assert_refused(self.box.start(new_id()), 20, "running")

    def test_stale_running_export_is_marked_interrupted(self) -> None:
        other = new_id(-600000)
        self.box.put_result(other, {"state": "running", "started_at": ts(-600)})
        (self.box.export_dir(other) / ".archive.partial").write_bytes(b"x")
        export_id = new_id()
        proc = self.box.start(export_id)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        old = self.box.result(other)
        self.assertEqual((old["state"], old["error"]), ("failed", "interrupted"))
        self.assertEqual([p.name for p in self.box.export_dir(other).iterdir()], ["result.json"])

    def test_refuse_old_or_missing_age(self) -> None:
        for target in (APT_AGE, None):  # Ubuntu's apt age 1.1 at the contract path; nothing there
            with self.subTest(age=target):
                self.box.install_age(target)
                proc = self.box.start(new_id())
                self.assert_refused(proc, 4, "precondition")
                if target is not None:
                    self.assertIn("need age >= 1.3.0", proc.stderr)

    def test_refuse_in_black_box(self) -> None:
        lockdown = self.box.root / "var/lib/legatto/status/lockdown.json"
        lockdown.write_text(json.dumps({"v": 1, "component": "lockdown", "mode": "blackbox", "ok": False}))
        self.assert_refused(self.box.start(new_id()), 21, "blackbox")
        lockdown.write_text("{broken")
        self.assertEqual(self.box.start(new_id()).returncode, 0)

    def test_lockdown_mode_does_not_block(self) -> None:
        (self.box.root / "var/lib/legatto/status/lockdown.json").write_text(json.dumps({"mode": "lockdown"}))
        self.assertEqual(self.box.start(new_id()).returncode, 0)

    def test_refuse_db_down_and_no_space(self) -> None:
        (self.box.state / "db-down").write_text("")
        self.assert_refused(self.box.start(new_id()), 4, "db_not_running")
        (self.box.state / "db-down").unlink()
        (self.box.state / "db-size").write_text(str(10 ** 15))
        self.assert_refused(self.box.start(new_id()), 4, "no_space")
        self.assertFalse(any(self.box.export_dir(new_id()).parent.iterdir()))

    def test_arguments(self) -> None:
        self.assertEqual(self.box.run("start", "--id", "../../etc", "--actor", ACTOR, "--json").returncode, 2)
        self.assertEqual(self.box.run("start", "--id", new_id(), "--actor", "{}", "--json").returncode, 2)
        self.assertEqual(self.box.run("start", "--id", new_id()).returncode, 2)
        export_id = new_id()
        self.assertEqual(self.box.start(export_id).returncode, 0)
        (self.box.export_dir(export_id) / "result.json").write_text(json.dumps(
            {"v": 1, "id": export_id, "state": "failed", "started_at": ts(), "finished_at": ts(),
             "error": "internal", "message": "x"}))
        self.assertEqual(self.box.start(export_id).returncode, 2)
        self.assertEqual(self.box.run("run", "--id", new_id()).returncode, 4)


class ExportFailures(unittest.TestCase):
    def setUp(self) -> None:
        ensure_groups()
        self.box = Sandbox()
        self.addCleanup(self.box.tmp.cleanup)
        self.id = new_id()
        proc = self.box.start(self.id)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def assert_failed(self, error: str) -> None:
        res = self.box.result(self.id)
        self.assertEqual(set(res), {"v", "id", "state", "started_at", "finished_at", "error", "message"})
        self.assertEqual((res["state"], res["error"]), ("failed", error))
        self.assertTrue(res["message"])
        self.assertEqual([p.name for p in self.box.export_dir(self.id).iterdir()], ["result.json"])
        st = self.box.status()
        self.assertEqual((st["state"], st["ok"], st["id"], st["bytes"]), ("failed", False, self.id, None))
        calls = self.box.calls_text()
        self.assertIn('"result":"failed"', calls)
        self.assertIn(f'"error":"{error}"', calls)

    def test_pg_dump_failure(self) -> None:
        (self.box.state / "dump-rc").write_text("1")
        proc = self.box.run("run", "--id", self.id, "--json")
        self.assertEqual(proc.returncode, 10, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["error"], "db_dump_failed")
        self.assert_failed("db_dump_failed")

    def test_sigterm_mid_dump_removes_partial_files(self) -> None:
        (self.box.state / "dump-hang").write_text("")
        proc = subprocess.Popen([sys.executable, str(TOOL), "run", "--id", self.id], env=self.box.env(),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        cipher = self.box.export_dir(self.id) / ".db.age"
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and not (cipher.exists() and cipher.stat().st_size > 1024 * 1024):
            time.sleep(0.1)
        self.assertTrue(cipher.exists(), "the ephemeral dump ciphertext was not written")
        # the ephemeral recipient is post-quantum (age-keygen -pq), never classical X25519
        header = cipher.read_bytes()[:4096]
        self.assertTrue(header.startswith(b"age-encryption.org/v1\n-> mlkem768x25519 "), header[:80])
        proc.send_signal(signal.SIGTERM)
        _, err = proc.communicate(timeout=60)
        self.assertEqual(proc.returncode, 10, err)
        self.assert_failed("interrupted")

    def test_black_box_between_start_and_run(self) -> None:
        (self.box.root / "var/lib/legatto/status/lockdown.json").write_text(json.dumps({"mode": "blackbox"}))
        self.assertEqual(self.box.run("run", "--id", self.id).returncode, 10)
        self.assert_failed("blackbox")

    def test_run_twice(self) -> None:
        (self.box.state / "dump-rc").write_text("1")
        self.assertEqual(self.box.run("run", "--id", self.id).returncode, 10)
        self.assertEqual(self.box.run("run", "--id", self.id).returncode, 4)


class ExportPrune(unittest.TestCase):
    def test_ttl(self) -> None:
        box = Sandbox()
        self.addCleanup(box.tmp.cleanup)
        self.assertEqual(box.run("prune").returncode, 0)  # no export directory yet
        fresh, expired, failed, running, stale, broken = (new_id(-i * 1000) for i in range(6, 0, -1))
        box.put_result(fresh, {"state": "ready", "started_at": ts(-700), "finished_at": ts(-590),
                               "file": "x.tar.age", "bytes": 1, "sha256": "0" * 64, "password": "a b"})
        box.put_result(expired, {"state": "ready", "started_at": ts(-900), "finished_at": ts(-601),
                                 "file": "x.tar.age", "bytes": 1, "sha256": "0" * 64, "password": "a b"})
        (box.export_dir(expired) / "x.tar.age").write_bytes(b"x")
        box.put_result(failed, {"state": "failed", "started_at": ts(-900), "finished_at": ts(-700),
                                "error": "internal", "message": "x"})
        box.put_result(running, {"state": "running", "started_at": ts(-10)})
        box.put_result(stale, {"state": "running", "started_at": ts(-3600)})
        box.export_dir(broken).mkdir(parents=True)
        (box.export_dir(broken) / "junk").write_text("x")
        old = time.time() - 700
        os.utime(box.export_dir(broken), (old, old))
        proc = box.run("prune", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(sorted(out["removed"]), sorted([expired, failed, broken]))
        self.assertEqual(out["interrupted"], [stale])
        left = sorted(p.name for p in (box.root / "var/lib/legatto/export").iterdir())
        self.assertEqual(left, sorted([fresh, running, stale]))
        self.assertEqual(box.result(stale)["error"], "interrupted")
        st = box.status()
        self.assertEqual((st["state"], st["id"]), ("failed", stale))
        # once everything expired the status goes back to idle
        for export_id in (fresh, running, stale):
            r = box.result(export_id)
            r.update(state="failed", finished_at=ts(-601), error="internal", message="x")
            box.put_result(export_id, r)
        self.assertEqual(box.run("prune").returncode, 0)
        self.assertEqual(list((box.root / "var/lib/legatto/export").iterdir()), [])
        st = box.status()
        self.assertEqual((st["state"], st["id"], st["ok"]), ("idle", None, True))


if __name__ == "__main__":
    unittest.main(verbosity=2)
