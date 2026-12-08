"""tests/ops: legatto-lockdown (inside the tests/ops image, the pinned age, fake docker/systemctl/host tools).

Covers CONTRACT §4.6 legatto-lockdown: the enable/disable state machine and its
exit codes, session revocation (database up and down), the black box slug
confirmation and availability (post-quantum recipients only, the pinned age
>= 1.3 at legatto_paths.age; Ubuntu's age 1.1 there is refused), `seal`
(ciphertext first, destruction only after it is complete; failures leave the
data), `seal` resume after an incomplete destruction, and the `unseal` round
trip (contents, modes and owners identical; ML-KEM-768 + X25519 stanza only;
wrong, X25519 and plugin identities and a damaged box refused).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(os.environ.get("REPO", Path(__file__).resolve().parents[2]))
TOOL = REPO / "sbin" / "legatto-lockdown"
OFFICE = json.dumps({"kind": "office-admin", "id": "szef-biura", "node": "biuro-laptop"})
VENDOR = json.dumps({"kind": "vendor", "id": "v-jan"})
REASON = "Podejrzenie włamania na laptop biura"
VOLUMES = ("legatto_db-data", "legatto_storage-data", "legatto_db-config")
AGE = Path("/opt/legatto/sbin/age")  # versions.yml legatto_host_binaries.age (tests/ops/Dockerfile)
AGE_KEYGEN = Path("/opt/legatto/sbin/age-keygen")
APT_AGE = Path("/usr/bin/age")  # Ubuntu noble age 1.1: no post-quantum recipients


def keygen(pq: bool = True) -> tuple[str, str]:
    """(identity file, recipient) from the pinned age-keygen: post-quantum, or plain X25519 with pq=False."""
    proc = subprocess.run([str(AGE_KEYGEN), "-pq" if pq else "-pq=false"], capture_output=True, text=True,
                          check=True)
    recipient = next(line.split(": ", 1)[1] for line in proc.stderr.splitlines() if line.startswith("Public key: "))
    return proc.stdout, recipient


FAKE = r'''#!/usr/bin/python3
"""Fake docker and systemctl for tests/ops/test_lockdown.py."""
import glob, json, os, shutil, sys

STATE = os.environ["FAKE_STATE"]
VOLROOT = os.path.join(STATE, "volumes")
ROOT = os.environ["LEGATTO_ROOT"]
name, argv = os.path.basename(sys.argv[0]), sys.argv[1:]
stdin = sys.stdin.read() if argv[:2] == ["exec", "-i"] else None
with open(os.path.join(STATE, "calls.jsonl"), "a") as fh:
    fh.write(json.dumps({"cmd": name, "argv": argv, "stdin": stdin}) + "\n")

def flag(f):
    return os.path.exists(os.path.join(STATE, f))

if name == "systemctl":
    if argv[:1] == ["list-unit-files"]:
        print("legatto-cron-notifications.timer enabled enabled")
        print("legatto-cron-sync-ics.timer disabled enabled")
    elif argv[:1] == ["is-enabled"]:
        sys.exit(1 if argv[-1] in ("legatto-update.timer", "legatto-cron-sync-ics.timer") else 0)
    sys.exit(0)

if argv[:2] == ["exec", "-i"]:
    if flag("db_down"):
        print("Error response from daemon: container is not running", file=sys.stderr)
        sys.exit(1)
    print("LGT|refresh_tokens|5\nLGT|sessions|3")
    sys.exit(0)
if argv[:2] == ["volume", "inspect"]:
    vol = argv[-1]
    base = os.path.join(VOLROOT, vol)
    if not os.path.isdir(base):
        print(f"Error: No such volume: {vol}", file=sys.stderr)
        sys.exit(1)
    with open(os.path.join(base, "labels.json")) as fh:
        labels = json.load(fh)
    print(json.dumps({"Name": vol, "Mountpoint": os.path.join(base, "_data"), "Labels": labels}))
    sys.exit(0)
if argv[:2] == ["volume", "rm"]:
    vol = argv[-1]
    boxes = glob.glob(os.path.join(ROOT, "var/lib/legatto/lockdown/blackbox-*.tar.age"))
    with open(os.path.join(STATE, "rm.log"), "a") as fh:
        fh.write(f"{vol} box={len(boxes)}\n")
    if flag(f"rm_fail_{vol}"):
        print("Error: volume is in use", file=sys.stderr)
        sys.exit(1)
    base = os.path.join(VOLROOT, vol)
    if not os.path.isdir(base):
        sys.exit(1)
    shutil.rmtree(base)
    sys.exit(0)
if argv[:2] == ["volume", "create"]:
    vol = argv[-1]
    labels = dict(argv[i + 1].split("=", 1) for i, a in enumerate(argv) if a == "--label")
    os.makedirs(os.path.join(VOLROOT, vol, "_data"))
    with open(os.path.join(VOLROOT, vol, "labels.json"), "w") as fh:
        json.dump(labels, fh)
    print(vol)
    sys.exit(0)
if argv[:1] == ["ps"]:
    if flag("in_use"):
        print("4f2a9c1d0b3e")
    sys.exit(0)
print(f"fake docker: unsupported {argv}", file=sys.stderr)
sys.exit(2)
'''

TOOL_SCRIPTS = {
    # every call is logged with the lockdown mode at that moment
    "legatto-policy": 'm=$(python3 -c \'import json,sys; print(json.load(open(sys.argv[1]))["mode"])\' '
                      '"$LEGATTO_ROOT/var/lib/legatto/lockdown/state.json")\n'
                      'echo "policy $* mode=$m" >> "$FAKE_STATE/tools.log"\necho \'{"variant":"x","changed":true}\'\n',
    "legatto-breakglass": 'echo "breakglass $1" >> "$FAKE_STATE/tools.log"\n'
                          'if [ "$1" = disable ]; then\n'
                          '  if [ -e "$FAKE_STATE/bg_open" ]; then rm "$FAKE_STATE/bg_open"; echo "{}"; exit 0; fi\n'
                          '  echo \'{"error":"no active window"}\'; exit 20\nfi\necho "{}"\n',
    "legatto-stack": 'echo "stack $*" >> "$FAKE_STATE/tools.log"\n',
    "legatto-audit": 'printf "%s\\n" "$*" >> "$FAKE_STATE/audit.log"\necho \'{"seq":7,"hash":"00"}\'\n',
}


def tree(base: Path) -> dict:
    """rel path -> (kind, mode, uid, gid, content hash or link target)."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(base):
        for name in sorted(dirnames + filenames):
            p = Path(dirpath) / name
            st = p.lstat()
            rel = str(p.relative_to(base))
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", 0, st.st_uid, st.st_gid, os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, "")
            else:
                out[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid,
                            hashlib.sha256(p.read_bytes()).hexdigest())
    return out


class Sandbox:
    def __init__(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.root = base / "root"
        self.fake = base / "fake"
        self.bin = base / "bin"
        self.volumes = self.fake / "volumes"
        for d in ("etc/legatto/secrets", "etc/legatto/lockdown", "etc/credstore.encrypted", "run/legatto/keys",  # gitleaks:allow
                  "var/backups/legatto/pg/20261130T020000Z", "var/lib/legatto/status", "usr/local/sbin",
                  "opt/legatto/sbin"):
            (self.root / d).mkdir(parents=True)
        self.volumes.mkdir(parents=True)
        self.bin.mkdir()
        self.install_age(AGE)
        (self.root / "etc/legatto/office.env").write_text("LEGATTO_SLUG=biuro-testowe\nLEGATTO_ENV=test\n")
        self.identity, self.recipient = keygen()
        self.other_identity, _ = keygen()
        self.x25519_identity, self.x25519_recipient = keygen(pq=False)
        (self.root / "etc/legatto/lockdown/recipients.txt").write_text(self.recipient + "\n")
        # data: secrets, dumps, volumes (owners as inside the containers)
        self.secret("etc/legatto/secrets/pii_field_key", os.urandom(32).hex().encode(), 0o400)
        self.secret("etc/legatto/secrets/pgsodium_root.key", os.urandom(32).hex().encode(), 0o400)
        self.secret("etc/credstore.encrypted/legatto-form-key", os.urandom(96), 0o600)
        self.secret("run/legatto/keys/pii_field_key", b"tmpfs-copy", 0o400)
        dump = self.root / "var/backups/legatto/pg/20261130T020000Z"
        (dump / "db.dump").write_bytes(b"PGDMP" + os.urandom(200_000))
        (dump / "meta.json").write_text('{"v":1}')
        db = self.volume("legatto_db-data", {"com.docker.compose.project": "legatto",
                                             "com.docker.compose.volume": "db-data"})
        (db / "base/5").mkdir(parents=True)
        (db / "PG_VERSION").write_text("15\n")
        (db / "base/5/16384").write_bytes(os.urandom(1_500_000))  # > one copy chunk
        (db / "base/5/empty").write_bytes(b"")
        (db / "pg_wal").mkdir()
        (db / "pg_wal/000000010000000000000001").write_bytes(os.urandom(70_000))
        os.symlink("../PG_VERSION", db / "pg_wal/version-link")
        for p in [db, *db.rglob("*")]:
            os.lchown(p, 101, 102)
            if p.is_dir() and not p.is_symlink():
                p.chmod(0o700)
            elif not p.is_symlink():
                p.chmod(0o600)
        storage = self.volume("legatto_storage-data", {"com.docker.compose.project": "legatto",
                                                       "com.docker.compose.volume": "storage-data"})
        (storage / "stub/legatto").mkdir(parents=True)
        (storage / "stub/legatto/skan-wniosku.pdf").write_bytes(os.urandom(40_000))
        config = self.volume("legatto_db-config", {"com.docker.compose.project": "legatto",
                                                   "com.docker.compose.volume": "db-config"})
        (config / "pgsodium_root.key").write_text(os.urandom(32).hex())
        os.chown(config / "pgsodium_root.key", 101, 102)
        (config / "pgsodium_root.key").chmod(0o600)
        fake = self.fake / "fake.py"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        for name in ("docker", "systemctl"):
            os.symlink(fake, self.bin / name)
        for name, body in TOOL_SCRIPTS.items():
            p = self.root / "usr/local/sbin" / name
            p.write_text("#!/bin/sh\n" + body)
            p.chmod(0o755)
        self.before = self.snapshot()

    def secret(self, rel: str, data: bytes, mode: int) -> None:
        p = self.root / rel
        p.write_bytes(data)
        p.chmod(mode)

    def install_age(self, target: Path | None) -> None:
        """legatto_paths.age under the sandbox root: a link to `target`, or absent."""
        link = self.root / "opt/legatto/sbin/age"
        if link.is_symlink() or link.exists():
            link.unlink()
        if target is not None:
            link.symlink_to(target)

    def volume(self, name: str, labels: dict) -> Path:
        base = self.volumes / name
        (base / "_data").mkdir(parents=True)
        (base / "labels.json").write_text(json.dumps(labels))
        return base / "_data"

    def snapshot(self) -> dict:
        snap = {f"vol:{v}": tree(self.volumes / v / "_data") for v in VOLUMES if (self.volumes / v).is_dir()}
        snap.update({f"vol-labels:{v}": json.loads((self.volumes / v / "labels.json").read_text())
                     for v in VOLUMES if (self.volumes / v).is_dir()})
        snap["pg"] = tree(self.root / "var/backups/legatto/pg")
        for rel in ("etc/legatto/secrets/pii_field_key", "etc/legatto/secrets/pgsodium_root.key",
                    "etc/credstore.encrypted/legatto-form-key"):
            p = self.root / rel
            snap[rel] = (stat.S_IMODE(p.stat().st_mode), p.read_bytes()) if p.exists() else None
        return snap

    def run(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess:
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "LEGATTO_ROOT": str(self.root), "FAKE_STATE": str(self.fake)}
        return subprocess.run([sys.executable, str(TOOL), *args], input=stdin, capture_output=True, text=True,
                              env=env, timeout=300)

    def flag(self, name: str, on: bool = True) -> None:
        p = self.fake / name
        if on:
            p.touch()
        elif p.exists():
            p.unlink()

    def calls(self, cmd: str) -> list:
        path = self.fake / "calls.jsonl"
        if not path.exists():
            return []
        return [c for c in map(json.loads, path.read_text().splitlines()) if c["cmd"] == cmd]

    def log(self, name: str) -> str:
        p = self.fake / name
        return p.read_text() if p.exists() else ""

    def state(self) -> dict:
        return json.loads((self.root / "var/lib/legatto/lockdown/state.json").read_text())

    def status(self) -> dict:
        return json.loads((self.root / "var/lib/legatto/status/lockdown.json").read_text())

    def boxes(self) -> list:
        d = self.root / "var/lib/legatto/lockdown"
        return sorted(d.glob("blackbox-*.tar.age")) if d.is_dir() else []


class LockdownTest(unittest.TestCase):
    def setUp(self) -> None:
        self.box = Sandbox()
        self.addCleanup(self.box.tmp.cleanup)

    def ok(self, proc: subprocess.CompletedProcess, code: int = 0) -> dict:
        self.assertEqual(proc.returncode, code, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        return json.loads(proc.stdout) if proc.stdout.strip() else {}

    def blackbox(self, office: str = "biuro-testowe") -> subprocess.CompletedProcess:
        return self.box.run("blackbox", "--office", office, "--reason", REASON, "--actor", OFFICE, "--json")

    # --- status, enable, disable ---------------------------------------------------------------

    def test_status_normal(self) -> None:
        doc = self.ok(self.box.run("status", "--json"))
        self.assertEqual((doc["component"], doc["mode"], doc["ok"], doc["blackbox_available"], doc["blackbox"]),
                         ("lockdown", "normal", True, True, None))
        self.assertEqual(self.box.status()["mode"], "normal")
        mode = stat.S_IMODE((self.box.root / "var/lib/legatto/status/lockdown.json").stat().st_mode)
        self.assertEqual(mode, 0o640)

    def test_enable_disable_state_machine(self) -> None:
        out = self.ok(self.box.run("enable", "--reason", REASON, "--actor", OFFICE, "--json"))
        self.assertEqual((out["mode"], out["sessions_revoked"], out["breakglass_closed"], out["policy_ok"]),
                         ("lockdown", 3, False, True))
        psql = self.box.calls("docker")[0]
        self.assertEqual(psql["argv"][:4], ["exec", "-i", "supabase-db", "psql"])
        self.assertIn("DELETE FROM auth.sessions", psql["stdin"])
        self.assertIn("DELETE FROM auth.refresh_tokens", psql["stdin"])
        state = self.box.state()
        self.assertEqual((state["mode"], state["reason"], state["actor"]["id"]), ("lockdown", REASON, "szef-biura"))
        status = self.box.status()
        self.assertEqual((status["mode"], status["ok"], status["reason"]), ("lockdown", False, REASON))
        self.assertIn('policy apply --json --actor {"kind": "system", "id": "legatto-lockdown"} '
                      'mode=lockdown', self.box.log("tools.log"))
        again = self.ok(self.box.run("enable", "--reason", REASON, "--actor", OFFICE, "--json"), 20)
        self.assertIn("message", again)
        out = self.ok(self.box.run("disable", "--actor", OFFICE, "--json"))
        self.assertEqual(out["mode"], "normal")
        self.assertEqual(self.box.status()["mode"], "normal")
        self.assertTrue(self.box.log("tools.log").rstrip().endswith("mode=normal"))
        self.ok(self.box.run("disable", "--actor", OFFICE, "--json"), 20)
        audit = self.box.log("audit.log")
        self.assertIn("--event lockdown.enable", audit)
        self.assertIn("--event lockdown.disable", audit)
        # the stack keeps running in a temporary lockdown
        self.assertNotIn("stack", self.box.log("tools.log"))

    def test_enable_with_database_down_still_locks(self) -> None:
        self.box.flag("db_down")
        out = self.ok(self.box.run("enable", "--reason", REASON, "--actor", OFFICE, "--json"))
        self.assertIsNone(out["sessions_revoked"])
        self.assertEqual(self.box.state()["mode"], "lockdown")

    def test_enable_closes_breakglass_window(self) -> None:
        self.box.flag("bg_open")
        out = self.ok(self.box.run("enable", "--reason", REASON, "--actor", OFFICE, "--json"))
        self.assertTrue(out["breakglass_closed"])
        self.assertIn("breakglass disable", self.box.log("tools.log"))

    def test_bad_arguments(self) -> None:
        self.ok(self.box.run("enable", "--reason", "krótko", "--actor", OFFICE, "--json"), 2)
        self.ok(self.box.run("enable", "--reason", REASON, "--actor", "{}", "--json"), 2)
        self.ok(self.box.run("enable", "--reason", REASON + "\x07", "--actor", OFFICE), 2)
        self.ok(self.box.run("bogus"), 2)
        self.assertFalse((self.box.root / "var/lib/legatto/lockdown/state.json").exists())

    # --- black box -----------------------------------------------------------------------------

    def test_blackbox_slug_mismatch(self) -> None:
        out = self.ok(self.blackbox("inne-biuro"), 2)
        self.assertEqual(out["error"], "office")
        self.assertIn("nie zgadza się", out["message"])
        self.assertFalse((self.box.root / "var/lib/legatto/lockdown/state.json").exists())
        self.assertEqual(self.box.calls("systemctl"), [])

    def test_blackbox_unavailable_without_recipients(self) -> None:
        recipients = self.box.root / "etc/legatto/lockdown/recipients.txt"
        last = self.box.recipient[-1]
        broken_checksum = self.box.recipient[:-1] + ("q" if last != "q" else "p")
        for content in (None, "", "age1-not-a-key\n", self.box.recipient + "\nssh-ed25519 AAAA\n",
                        self.box.x25519_recipient + "\n",  # classical X25519 only: not post-quantum
                        self.box.recipient + "\n" + self.box.x25519_recipient + "\n",  # mixed: age refuses it too
                        "age1yubikey1" + "q" * 59 + "\n",  # plugin recipient: no plugins on the server
                        broken_checksum + "\n"):  # PQ format but invalid Bech32: age itself rejects it
            with self.subTest(content=content if content is None else content[:40]):
                if content is None:
                    recipients.unlink()
                else:
                    recipients.write_text(content)
                out = self.ok(self.blackbox(), 22)
                self.assertEqual(out["error"], "unavailable")
                self.assertFalse(self.ok(self.box.run("status", "--json"))["blackbox_available"])
                self.assertEqual(self.box.state()["mode"] if (self.box.root / "var/lib/legatto/lockdown/state.json")
                                 .exists() else "normal", "normal")
        self.assertEqual(self.box.calls("systemctl"), [])

    def test_recipients_file_with_comment_and_two_keys(self) -> None:
        _, second = keygen()
        (self.box.root / "etc/legatto/lockdown/recipients.txt").write_text(
            f"# black box (RUNBOOK §0.7)\n{self.box.recipient}\n\n{second}\n")
        self.assertTrue(self.ok(self.box.run("status", "--json"))["blackbox_available"])

    def test_blackbox_unavailable_without_usable_age(self) -> None:
        for target in (None, APT_AGE):  # missing; Ubuntu's apt age 1.1 at the contract path
            with self.subTest(age=str(target)):
                self.box.install_age(target)
                self.assertFalse(self.ok(self.box.run("status", "--json"))["blackbox_available"])
                proc = self.blackbox()
                self.assertEqual(self.ok(proc, 22)["error"], "unavailable")
                if target is not None:
                    self.assertIn("need age >= 1.3.0", proc.stderr)
        self.assertFalse((self.box.root / "var/lib/legatto/lockdown/state.json").exists())
        self.assertEqual(self.box.calls("systemctl"), [])
        # age replaced between `blackbox` and the seal unit: nothing is destroyed
        self.box.install_age(AGE)
        self.ok(self.blackbox())
        self.box.install_age(APT_AGE)
        self.ok(self.box.run("seal"), 30)
        self.assertEqual(self.box.status()["blackbox"]["error"], "age_unavailable")
        self.assertEqual(self.box.snapshot(), self.box.before)
        self.assertEqual(self.box.boxes(), [])

    def test_blackbox_seal_unseal_round_trip(self) -> None:
        self.box.flag("bg_open")
        self.ok(self.box.run("enable", "--reason", REASON, "--actor", OFFICE))
        out = self.ok(self.blackbox())
        self.assertEqual((out["mode"], out["state"]), ("blackbox", "sealing"))
        state = self.box.state()
        self.assertEqual(state["previous_mode"], "lockdown")
        self.assertEqual(sorted(state["timers_enabled"]),
                         ["legatto-cron-notifications.timer", "legatto-intake-fetch.timer", "legatto-pgdump.timer",
                          "legatto-restore-test.timer", "legatto-site-publisher.timer"])
        argvs = [c["argv"] for c in self.box.calls("systemctl")]
        for timer in ("legatto-pgdump.timer", "legatto-update.timer", "legatto-cron-sync-ics.timer"):
            self.assertIn(["disable", "--now", timer], argvs)
        self.assertTrue(any(a[0] == "stop" and "legatto-export@*.service" in a for a in argvs))
        self.assertIn(["start", "--no-block", "legatto-lockdown-seal.service"], argvs)
        tools = self.box.log("tools.log")
        self.assertIn("breakglass reconcile", tools)
        self.assertIn("stack down", tools)
        self.assertEqual(self.box.status()["blackbox"]["state"], "sealing")
        # the office cannot lift it, nothing else can be started
        self.assertEqual(self.ok(self.box.run("disable", "--actor", OFFICE, "--json"), 21)["error"], "blackbox")
        self.ok(self.box.run("enable", "--reason", REASON, "--actor", OFFICE, "--json"), 20)
        self.ok(self.blackbox(), 20)

        sealed = self.ok(self.box.run("seal", "--json"))
        self.assertEqual(sealed["state"], "sealed")
        boxes = self.box.boxes()
        self.assertEqual(len(boxes), 1)
        self.assertEqual(stat.S_IMODE(boxes[0].stat().st_mode), 0o600)
        self.assertEqual(hashlib.sha256(boxes[0].read_bytes()).hexdigest(), sealed["sha256"])
        self.assertEqual(boxes[0].stat().st_size, sealed["bytes"])
        # destruction happened, and only after the complete ciphertext existed
        rm = self.box.log("rm.log").splitlines()
        self.assertEqual(sorted(line.split()[0] for line in rm), sorted(VOLUMES))
        self.assertTrue(all(line.endswith("box=1") for line in rm), rm)
        for v in VOLUMES:
            self.assertFalse((self.box.volumes / v).exists())
        self.assertEqual(list((self.box.root / "var/backups/legatto/pg").iterdir()), [])
        for rel in ("etc/legatto/secrets/pii_field_key", "etc/legatto/secrets/pgsodium_root.key",
                    "etc/credstore.encrypted/legatto-form-key", "run/legatto/keys/pii_field_key"):
            self.assertFalse((self.box.root / rel).exists(), rel)
        self.assertEqual(list((self.box.root / "var/lib/legatto/lockdown").glob(".*part")), [])
        status = self.box.status()
        self.assertEqual((status["mode"], status["blackbox"]["state"], status["blackbox"]["sha256"]),
                         ("blackbox", "sealed", sealed["sha256"]))
        self.assertIn("--event lockdown.sealed", self.box.log("audit.log"))
        # post-quantum stanza only (ML-KEM-768 + X25519), never a classical X25519 one
        header = boxes[0].read_bytes()[:4096]
        self.assertIn(b"\n-> mlkem768x25519 ", header)
        self.assertNotIn(b"\n-> X25519 ", header)
        # the vendor can read the box with plain age (>= 1.3) + tar
        ident = Path(self.box.tmp.name) / "id.txt"
        ident.write_text(self.box.identity)
        listing = subprocess.run(f"{AGE} -d -i {ident} {boxes[0]} | tar -t", shell=True, capture_output=True,
                                 text=True, check=True).stdout.split()
        self.assertEqual((listing[0], listing[-1]), ("header.json", "manifest.json"))
        self.assertIn("secrets/pgsodium_root.key", listing)
        self.assertIn("volumes/legatto_db-data/base/5/16384", listing)
        self.ok(self.box.run("seal"), 20)  # nothing left to seal

        self.ok(self.box.run("unseal", "--actor", VENDOR, "--json"), 2)  # identity required now
        wrong = self.box.run("unseal", "--identity-stdin", "--actor", VENDOR, "--json",
                             stdin=self.box.other_identity)
        self.ok(wrong, 40)
        self.assertEqual(self.box.state()["mode"], "blackbox")
        self.ok(self.box.run("unseal", "--identity-stdin", "--actor", VENDOR, "--json", stdin="AGE-PLUGIN-YUBIKEY-1X"),
                2)
        self.ok(self.box.run("unseal", "--identity-stdin", "--actor", VENDOR, "--json",
                             stdin=self.box.x25519_identity), 2)
        self.assertEqual(self.box.state()["mode"], "blackbox")
        out = self.ok(self.box.run("unseal", "--identity-stdin", "--actor", VENDOR, "--json",
                                   stdin=self.box.identity))
        self.assertEqual((out["mode"], out["restored"]), ("normal", True))
        self.assertEqual(self.box.snapshot(), self.box.before)
        self.assertEqual(self.box.state()["mode"], "normal")
        self.assertEqual(self.box.status()["mode"], "normal")
        self.assertEqual(self.box.boxes(), [])
        argvs = [c["argv"] for c in self.box.calls("systemctl")]
        for timer in state["timers_enabled"]:
            self.assertIn(["enable", "--now", timer], argvs)
        self.assertNotIn(["enable", "--now", "legatto-update.timer"], argvs)
        self.assertIn(["restart", "legatto-secrets-render.service"], argvs)
        self.assertEqual(argvs[-1], ["start", "--no-block", "legatto-stack.service"])
        self.assertTrue(self.box.log("tools.log").rstrip().splitlines()[-2].endswith("mode=normal"))
        self.assertIn("--event lockdown.unseal", self.box.log("audit.log"))
        self.ok(self.box.run("unseal", "--identity-stdin", "--actor", VENDOR, "--json", stdin=self.box.identity),
                20)

    def test_seal_failure_leaves_data(self) -> None:
        self.ok(self.blackbox())
        # answers --version and the empty availability probe like age 1.4, fails on real data
        broken = Path(self.box.tmp.name) / "broken-age"
        broken.write_text("#!/bin/sh\n[ \"$1\" = --version ] && { echo v1.4.0; exit 0; }\n"
                          "n=$(wc -c)\n[ \"$n\" -eq 0 ] && { printf 'age-encryption.org/v1\\n'; exit 0; }\nexit 1\n")
        broken.chmod(0o755)
        self.box.install_age(broken)
        self.ok(self.box.run("seal"), 30)
        self.assertEqual(self.box.status()["blackbox"]["error"], "age_failed")
        self.assertEqual(self.box.snapshot(), self.box.before)
        self.assertEqual(self.box.boxes(), [])
        self.assertEqual(self.box.log("rm.log"), "")
        self.assertTrue((self.box.root / "run/legatto/keys/pii_field_key").exists())
        self.assertEqual(list((self.box.root / "var/lib/legatto/lockdown").glob(".*part")), [])
        self.assertIn("--event lockdown.seal_failed", self.box.log("audit.log"))
        # nothing was destroyed: unseal needs no identity and restores normal operation
        out = self.ok(self.box.run("unseal", "--actor", VENDOR, "--json"))
        self.assertEqual((out["mode"], out["restored"]), ("normal", False))
        self.assertEqual(self.box.snapshot(), self.box.before)

    def test_seal_refuses_volume_in_use(self) -> None:
        self.ok(self.blackbox())
        self.box.flag("in_use")
        self.ok(self.box.run("seal"), 30)
        self.assertEqual(self.box.status()["blackbox"]["error"], "volumes_in_use")
        self.assertEqual(self.box.snapshot(), self.box.before)
        self.box.flag("in_use", False)
        self.ok(self.box.run("seal"))  # retry through the seal unit works

    def test_seal_resumes_incomplete_destruction(self) -> None:
        self.ok(self.blackbox())
        self.box.flag("rm_fail_legatto_storage-data")
        self.ok(self.box.run("seal"), 31)
        status = self.box.status()
        self.assertEqual((status["blackbox"]["state"], status["blackbox"]["error"]), ("failed", "destroy_incomplete"))
        self.assertEqual(len(self.box.boxes()), 1)
        first = self.box.boxes()[0].read_bytes()
        self.box.flag("rm_fail_legatto_storage-data", False)
        self.ok(self.box.run("seal"))
        self.assertEqual(self.box.boxes()[0].read_bytes(), first)  # no second encryption
        self.assertFalse((self.box.volumes / "legatto_storage-data").exists())
        self.assertEqual(self.box.status()["blackbox"]["state"], "sealed")

    def test_unseal_refuses_damaged_box(self) -> None:
        self.ok(self.blackbox())
        self.ok(self.box.run("seal"))
        path = self.box.boxes()[0]
        data = bytearray(path.read_bytes())
        data[len(data) // 2] ^= 0xFF
        path.write_bytes(bytes(data))
        proc = self.box.run("unseal", "--identity-stdin", "--actor", VENDOR, "--json", stdin=self.box.identity)
        self.ok(proc, 41)
        self.assertEqual(self.box.state()["mode"], "blackbox")
        self.assertTrue(path.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
