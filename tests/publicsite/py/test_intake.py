"""Two-process intake on a fake Cloudflare queue (CONTRACT §6 publicsite):
duplicate rejected, bad signature quarantined, ack only after the write."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

from fixture import OFFICE_KID, OFFICE_PUB, SBIN, SIGNER_SECRET, Harness, make_envelope

import hs1_sign  # noqa: I001  (fakes/, on sys.path once fixture is imported)

from legatto_publicsite import ed25519, envelope, hs1, intake
from legatto_publicsite.intake import scram_verifier


class IntakeTest(Harness):
    def fetch(self) -> tuple[int, dict, str]:
        """One timer run: fetch container, host gate, then (fake systemctl) the processor unit."""
        return self.tool("legatto-intake", "fetch")

    def runs(self, command: str) -> list[dict]:
        return [d for d in self.jsonl("docker.jsonl") if d["command"][:2] == ["/app/server/intake.mjs", command]]

    def test_r9_isolation_of_the_two_containers(self) -> None:
        self.push(make_envelope(), "m1")
        code, out, err = self.fetch()
        self.assertEqual(code, 0, err)
        fetch, process = self.runs("fetch")[0], self.runs("process")[0]

        self.assertEqual(fetch["network"], "legatto-egress-intake")
        self.assertEqual(fetch["env"]["HTTPS_PROXY"], "http://egress-intake:4750")
        self.assertIn("/run/credentials/legatto-cf-queues-token", fetch["mounts"])
        self.assertNotIn("/run/credentials/legatto-form-key", fetch["mounts"])
        self.assertNotIn("/run/credentials/legatto-db-intake", fetch["mounts"])
        self.assertNotIn("/intake/quarantine", fetch["mounts"])

        self.assertEqual(process["network"], "legatto-int")
        self.assertNotIn("HTTPS_PROXY", process["env"])
        self.assertNotIn("/run/credentials/legatto-cf-queues-token", process["mounts"])
        self.assertIn("/run/credentials/legatto-form-key", process["mounts"])
        self.assertEqual(process["env"]["LEGATTO_FORM_KEY_FILE"], "/run/credentials/legatto-form-key")
        self.assertIn("/run/credentials/legatto-db-intake", process["mounts"])
        self.assertTrue(process["readonly"]["/etc/legatto/intake/signers.d"])
        # The processor sees only gate-approved envelopes (ready/), mounted as its inbox.
        self.assertTrue(process["mounts"]["/intake/inbox"].endswith("/intake/ready"))

        for spec in (fetch, process):
            self.assertEqual(spec["user"], "65532:65532")
            self.assertIn("--read-only", spec["flags"])
            self.assertIn("--cap-drop=ALL", spec["flags"])
            self.assertIn("--security-opt=no-new-privileges", spec["flags"])
            self.assertEqual(spec["image"], "ghcr.io/jakublog/legatto/app@sha256:" + "a" * 64)
            for dst, src in spec["mounts"].items():
                if dst.startswith("/run/credentials/"):
                    self.assertTrue(spec["readonly"][dst], dst)
                    self.assertTrue(src.startswith(str(self.root / "run/legatto/credentials")), src)
        # Staged credentials are removed after each run.
        self.assertEqual(list((self.root / "run/legatto/credentials").rglob("legatto-*")), [])

    def test_valid_message_is_stored_once_and_acked_only_after_the_write(self) -> None:
        self.push(make_envelope(), "m1")
        code, out, err = self.fetch()
        self.assertEqual(code, 0, err)
        self.assertEqual(out["gate"]["ready"], 1)
        self.assertEqual(len(self.fake_json("db.json")["cases"]), 1)
        # Processed and committed, but the ack goes out only with the next fetch.
        self.assertFalse(self.queue_messages()["m1"]["acked"])
        ack = json.loads((self.intake_dir("acks") / "m1.json").read_text())
        self.assertEqual((ack["action"], ack["outcome"]), ("ack", "inserted"))
        code, out, _ = self.fetch()
        self.assertEqual(out["fetch"]["acked"], 1)
        self.assertTrue(self.queue_messages()["m1"]["acked"])
        self.assertEqual(list(self.intake_dir("acks").iterdir()), [])
        status = self.status("intake")
        self.assertEqual((status["component"], status["ok"], status["backlog"], status["failed"], status["quarantined"]),
                         ("intake", True, 0, 0, 0))
        self.assertRegex(status["last_ok_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_database_down_means_no_ack_and_redelivery(self) -> None:
        self.push(make_envelope(), "m1")
        self.flag("db_down")
        self.fetch()
        self.assertEqual(self.fake_json("db.json", {"cases": []})["cases"], [])
        self.fetch()  # sends the retry, not an ack
        msg = self.queue_messages()["m1"]
        self.assertFalse(msg["acked"])
        self.flag("db_down", False)
        self.fetch()  # redelivered -> stored
        self.fetch()  # ack
        self.assertTrue(self.queue_messages()["m1"]["acked"])
        self.assertEqual(len(self.fake_json("db.json")["cases"]), 1)
        self.assertGreaterEqual(self.status("intake")["failed"], 1)

    def test_processor_crash_leaves_the_message_in_the_queue(self) -> None:
        self.push(make_envelope(), "m1")
        self.flag("process_crash")
        code, _, _ = self.fetch()
        self.assertEqual(code, 0)
        self.assertEqual(self.fake_json("db.json", {"cases": []})["cases"], [])
        self.assertEqual(list(self.intake_dir("acks").iterdir()), [])
        self.assertFalse(self.status("intake")["ok"])
        self.flag("process_crash", False)
        self.tool("legatto-intake", "process")  # e.g. the unit restarted
        self.fetch()
        self.assertTrue(self.queue_messages()["m1"]["acked"])
        self.assertEqual(len(self.fake_json("db.json")["cases"]), 1)

    def test_idle_queue_keeps_the_intake_fresh_but_a_stuck_message_does_not(self) -> None:
        code, _, err = self.fetch()  # empty queue: nothing to process, the pipeline is healthy
        self.assertEqual(code, 0, err)
        idle_ok = self.status("intake")["last_ok_at"]
        self.assertRegex(idle_ok, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.push(make_envelope(), "m1")
        self.flag("process_crash")
        time.sleep(1.1)
        self.fetch()
        self.fetch()  # message still in flight: the fetch alone must not refresh the age
        self.assertEqual(self.status("intake")["last_ok_at"], idle_ok)

    def test_duplicate_envelope_is_rejected(self) -> None:
        body = make_envelope()
        self.push(body, "m1")
        self.fetch()
        self.fetch()
        self.push(body, "m2")  # replay of a valid, already stored envelope
        code, out, _ = self.fetch()
        self.assertEqual(out["gate"]["duplicate"], 1)
        self.assertEqual(len(self.fake_json("db.json")["cases"]), 1)
        self.fetch()
        self.assertTrue(self.queue_messages()["m2"]["acked"])
        self.assertEqual(len(self.runs("process")), 1, "the replay never reached the key-holding process")

    def test_same_envelope_twice_in_one_batch_is_held_then_rejected(self) -> None:
        body = make_envelope()
        self.push(body, "m1")
        self.push(body, "m2")
        code, out, _ = self.fetch()
        self.assertEqual((out["gate"]["ready"], out["gate"]["held"]), (1, 1))
        self.fetch()
        self.fetch()
        self.assertEqual(len(self.fake_json("db.json")["cases"]), 1)
        self.assertTrue(all(m["acked"] for m in self.queue_messages().values()))

    def test_app_level_duplicate_of_a_new_envelope_is_rejected_by_the_processor(self) -> None:
        form = os.urandom(envelope.FORM_CT_SIZE)
        self.push(make_envelope(form=form), "m1")
        self.fetch()
        self.push(make_envelope(form=form), "m2")  # re-wrapped same sealed form, different envelope bytes
        self.fetch()
        self.fetch()
        self.assertEqual(len(self.fake_json("db.json")["cases"]), 1)
        self.assertTrue(self.queue_messages()["m2"]["acked"])

    def test_bad_signature_goes_to_quarantine(self) -> None:
        tampered = bytearray(make_envelope())
        tampered[-1] ^= 0x01
        self.push(bytes(tampered), "bad")
        code, out, _ = self.fetch()
        self.assertEqual(out["gate"]["quarantined"], 1)
        meta = json.loads((self.intake_dir("quarantine") / "bad.json").read_text())
        self.assertEqual((meta["reason"], meta["gate"]), ("bad_signature", "host"))
        self.assertEqual((self.intake_dir("quarantine") / "bad.bin").read_bytes(), bytes(tampered))
        self.assertEqual(oct((self.intake_dir("quarantine") / "bad.bin").stat().st_mode & 0o777), "0o600")
        self.assertEqual(self.runs("process"), [], "nothing reached the key-holding process")
        self.fetch()
        self.assertTrue(self.queue_messages()["bad"]["acked"])
        audit = [a for a in self.jsonl("audit.jsonl") if a["event"] == "intake.quarantine"]
        self.assertEqual(audit[0]["params"], {"count": 1, "reasons": {"bad_signature": 1}, "gate": "host"})
        self.assertEqual(audit[0]["actor"], {"kind": "system", "id": "legatto-intake"})
        status = self.status("intake")
        self.assertEqual((status["quarantined"], status["failed"]), (1, 1))

    def test_other_gate_rejections(self) -> None:
        good = make_envelope()
        cases = {
            "size": good[:-1],
            "lgf1size": good[:25278],
            "magic": b"LGF1" + make_envelope()[4:],
            "version": make_envelope()[:4] + b"\x01" + good[5:],
            "kind": good[:5] + b"\x03" + good[6:],
            "signer": make_envelope(secret=hashlib.sha256(b"rogue worker").digest() * 2),
            "office": make_envelope(office_kid=b"\x00" * 8),
            "old": make_envelope(received_at_ms=1_600_000_000_000),
        }
        for msg_id, body in cases.items():
            self.push(body, msg_id)
        self.fetch()
        reasons = {p.stem: json.loads(p.read_text())["reason"] for p in self.intake_dir("quarantine").glob("*.json")}
        self.assertEqual(reasons, {"size": "bad_size", "lgf1size": "bad_size", "magic": "bad_magic",
                                   "version": "bad_version", "kind": "bad_kind", "signer": "unknown_signer",
                                   "office": "unknown_office_kid", "old": "expired"})
        self.assertEqual(self.fake_json("db.json", {"cases": []})["cases"], [])

    def test_each_half_of_the_hybrid_signature_is_required(self) -> None:
        body = make_envelope()
        signed = envelope.SIGNATURE_DOMAIN + body[:envelope.SIGNED_HEADER_SIZE] + body[envelope.META_OFFSET:]
        other = hashlib.sha256(b"other worker").digest() * 2
        halves = {
            # valid Ed25519 of the listed Worker + ML-DSA of another key over the same bytes, and vice versa
            "ed_only": ed25519.sign(SIGNER_SECRET[:32], signed) + hs1_sign.mldsa_sign(other[32:], signed),
            "mldsa_only": ed25519.sign(other[:32], signed) + hs1_sign.mldsa_sign(SIGNER_SECRET[32:], signed),
            "both": hs1_sign.sign(SIGNER_SECRET, signed),
        }
        for msg_id, sig in halves.items():
            self.push(body[:envelope.SIGNED_HEADER_SIZE] + sig + body[envelope.META_OFFSET:], msg_id)
        code, out, err = self.fetch()
        self.assertEqual(code, 0, err)
        reasons = {p.stem: json.loads(p.read_text())["reason"] for p in self.intake_dir("quarantine").glob("*.json")}
        self.assertEqual(reasons, {"ed_only": "bad_signature", "mldsa_only": "bad_signature"})
        self.assertEqual(out["gate"]["ready"], 1)

    def test_lgf1_signer_files_are_ignored(self) -> None:
        signers = self.root / "etc/legatto/intake/signers.d"
        (signers / "0011223344556677.pub").write_text(base64.b64encode(b"\x01" * 32).decode() + "\n")
        self.assertEqual(list(envelope.load_signers(signers)), [hs1.key_id(hs1.public_key(SIGNER_SECRET))])
        self.push(make_envelope(), "m1")
        code, out, err = self.fetch()
        self.assertEqual((code, out["gate"]["ready"]), (0, 1), err)
    # NV5: inbox/ and acks/ are written by the containers; the root gate must
    # not follow a link, block on a FIFO or read an unbounded file from them.
    def inbox_record(self, msg_id: str) -> bytes:
        return json.dumps({"v": 1, "queue": "forms", "msg_id": msg_id, "lease_id": "l1", "attempts": 1,
                           "timestamp_ms": 0, "body_b64": base64.b64encode(make_envelope()).decode()}).encode()

    def test_gate_does_not_block_on_a_fifo_in_the_inbox(self) -> None:
        self.fetch()  # creates the intake directories
        os.mkfifo(self.intake_dir("inbox") / "a.json")
        result = subprocess.run([sys.executable, str(SBIN / "legatto-intake"), "fetch"], capture_output=True,
                                text=True, env=self.env, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.intake_dir("quarantine") / "a.invalid").exists())

    def test_gate_rejects_links_and_oversized_inbox_files(self) -> None:
        self.fetch()
        inbox = self.intake_dir("inbox")
        outside = self.tmp / "outside.json"
        outside.write_bytes(self.inbox_record("b"))
        os.symlink(outside, inbox / "b.json")
        (inbox / "c.json").write_bytes(self.inbox_record("c") + b" " * (1 << 20))
        self.push(make_envelope(), "m1")
        code, out, err = self.fetch()
        self.assertEqual(code, 0, err)
        self.assertEqual((out["gate"]["invalid"], out["gate"]["ready"]), (2, 1))
        self.assertEqual(sorted(p.name for p in self.intake_dir("quarantine").glob("*.invalid")),
                         ["b.invalid", "c.invalid"])
        self.assertEqual(len(self.fake_json("db.json")["cases"]), 1)

    def test_ack_files_are_read_without_links_or_blocking(self) -> None:
        acks = self.tmp / "acks"
        acks.mkdir()
        os.mkfifo(acks / "a.json")
        target = self.tmp / "target.json"
        target.write_text('{"action": "ack"}')
        os.symlink(target, acks / "b.json")
        (acks / "c.json").write_text('{"action": "retry"}')

        def timeout(*_: object) -> None:
            raise TimeoutError("blocked reading acks/")

        previous = signal.signal(signal.SIGALRM, timeout)
        signal.alarm(10)
        try:
            actions = intake._ack_actions(SimpleNamespace(acks=acks))
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
        self.assertEqual(actions, {"a": "?", "b": "?", "c": "retry"})

    def test_worker_generated_vectors_pass_the_gate(self) -> None:
        vectors_file = os.environ.get("LEGATTO_VECTOR_FILE")
        if not vectors_file:
            self.skipTest("LEGATTO_VECTOR_FILE not set (run.sh sets it after the Worker tests)")
        vectors = json.loads(Path(vectors_file).read_text())
        signer = base64.b64decode(vectors["signer_pub"])
        self.assertEqual(hs1.key_id(signer).hex(), vectors["signer_kid"])
        signers = {bytes.fromhex(vectors["signer_kid"]): signer}
        kids = {bytes.fromhex(vectors["office_kid"])}
        self.assertEqual(vectors["office_kid"], hs1.key_id(base64.b64decode(vectors["office_pub"])).hex())
        self.assertEqual({v["kind"] for v in vectors["envelopes"]}, {1, 2})
        for v in vectors["envelopes"]:
            body = base64.b64decode(v["envelope_b64"])
            now = int(time.time() * 1000)
            verdict = envelope.check(body, kids, signers, now)
            self.assertTrue(verdict.ok, verdict.reason)
            self.assertEqual(verdict.kind, {1: "submission", 2: "selftest"}[v["kind"]])
            self.assertEqual(verdict.digest, v["sha256"])
            for offset in (40, 100, envelope.META_OFFSET + 1, envelope.CT_OFFSET + 1, envelope.ENVELOPE_SIZE - 1):
                flipped = bytearray(body)
                flipped[offset] ^= 0x80
                self.assertEqual(envelope.check(bytes(flipped), kids, signers, now).reason, "bad_signature", offset)

    def test_missing_cloudflare_bootstrap_is_a_precondition(self) -> None:
        (self.root / "etc/legatto/publicsite/cloudflare.json").unlink()
        code, out, _ = self.fetch()
        self.assertEqual(code, 4)
        self.assertFalse(out["ok"])

    def test_keygen_refuses_to_overwrite_and_writes_credstore(self) -> None:
        code, out, _ = self.tool("legatto-intake", "keygen")
        self.assertEqual(code, 31)
        (self.root / "etc/credstore.encrypted/legatto-form-key").unlink()
        (self.root / "etc/credstore.encrypted/legatto-selftest-key").unlink()
        (self.root / "etc/legatto/intake/keys/current.json").write_text(json.dumps(
            {"v": 1, "kid": "00" * 8, "x25519": base64.b64encode(b"\x09" * 32).decode()}))  # LGF1 leftover
        code, out, err = self.tool("legatto-intake", "keygen")
        self.assertEqual(code, 0, err)
        self.assertEqual((out["kid"], out["alg"], out["rotated"]), (OFFICE_KID.hex(), "xwing", False))
        stored = (self.root / "etc/credstore.encrypted/legatto-form-key").read_bytes()
        self.assertTrue(stored.startswith(b"FAKE-CREDS\n"))
        self.assertEqual(stored.split(b"\n")[1].split(b" ")[0], OFFICE_KID.hex().encode())
        current = json.loads((self.root / "etc/legatto/intake/keys/current.json").read_text())
        self.assertEqual(current, {"v": 2, "kid": OFFICE_KID.hex(), "alg": "xwing",
                                   "pub": base64.b64encode(OFFICE_PUB).decode()})
        keygen = [d for d in self.jsonl("docker.jsonl") if d["command"][1] == "keygen"][0]
        self.assertEqual(keygen["network"], "none")
        # New HS1 self-test key: base64 of the 64-byte secret in the credstore, its public half in selftest.pub.
        secret = base64.b64decode((self.root / "etc/credstore.encrypted/legatto-selftest-key").read_bytes()[11:])
        self.assertEqual(len(secret), hs1.SECRET_SIZE)
        pub = base64.b64decode((self.root / "etc/legatto/intake/selftest.pub").read_text())
        self.assertEqual(pub, hs1.public_key(secret))
        self.assertEqual(out["selftest_kid"], hs1.key_id(pub).hex())

    def test_keygen_waits_for_an_lgf2_release(self) -> None:
        (self.root / "etc/credstore.encrypted/legatto-form-key").unlink()
        self.install_release("1.3.0", worker_js=b"export default { lgf1: true }", envelope_format=None)
        code, out, err = self.tool("legatto-intake", "keygen")
        self.assertEqual(code, 5, err)
        self.assertIn("LGF1", err)
        self.assertEqual([d for d in self.jsonl("docker.jsonl") if d["command"][1:2] == ["keygen"]], [])
        # A bundle that speaks LGF2 but an app image that answers like LGF1: also 5, no key stored.
        self.install_release("1.4.1")
        self.flag("keygen_lgf1")
        code, out, err = self.tool("legatto-intake", "keygen")
        self.assertEqual(code, 5, err)
        self.assertFalse((self.root / "etc/credstore.encrypted/legatto-form-key").exists())
        self.assertEqual(list((self.root / "run/legatto/credentials").rglob("key")), [])

    def test_selftest_needs_an_xwing_form_key(self) -> None:
        (self.root / "etc/legatto/intake/keys/current.json").write_text(json.dumps(
            {"v": 1, "kid": OFFICE_KID.hex(), "x25519": base64.b64encode(b"\x09" * 32).decode()}))
        code, out, err = self.selftest()
        self.assertEqual(code, 4, err)
        self.assertEqual(self.runs("selftest"), [])

    # --- selftest --wait: the three proofs verify.sh form.selftest relies on --------------

    def selftest(self, *extra: str) -> tuple[int, dict, str]:
        # The fake Worker signs with the key worker-deploy would have uploaded (signers.d has its public half).
        (self.state / "worker_signing_key").write_text(base64.b64encode(SIGNER_SECRET).decode())
        return self.tool("legatto-intake", "selftest", "--mode", "verify", *extra)

    def test_selftest_without_wait_only_sends(self) -> None:
        code, out, err = self.selftest()
        self.assertEqual(code, 0, err)
        self.assertEqual(out["sent"]["status"], 202)
        self.assertNotIn("queue", out)
        self.assertEqual(self.runs("fetch"), [])

    def test_selftest_wait_proves_ciphertext_in_queue_storage_and_removal(self) -> None:
        code, out, err = self.selftest("--wait", "30")
        self.assertEqual(code, 0, err)
        self.assertTrue(out["ok"])
        self.assertEqual(out["queue"], {"bytes": envelope.ENVELOPE_SIZE, "fixed_size": True, "plaintext": [],
                                        "opaque": True})
        self.assertEqual((out["received"], out["removed"]), ("selftest", "accepted"))
        self.assertRegex(out["ref"], r"^[0-9a-f]{8}$")
        self.assertTrue(self.queue_messages()[out["msg_id"]]["acked"], "the ack reached the queue")
        self.assertEqual(list(self.intake_dir("state/selftest").iterdir()), [], "the gate copy is removed")
        self.assertIn("verify", self.runs("selftest")[0]["command"])
        # pull + process, then the run that sends the ack
        self.assertEqual(len(self.runs("fetch")), 2)

    def test_selftest_plaintext_in_the_queue_fails_the_proof(self) -> None:
        self.flag("selftest_plaintext")
        code, out, _ = self.selftest("--wait", "30")
        self.assertEqual(code, 32)
        self.assertFalse(out["ok"])
        self.assertFalse(out["queue"]["opaque"])
        self.assertIn("marker", out["queue"]["plaintext"])

    def test_selftest_ack_not_accepted_is_not_proof_of_removal(self) -> None:
        self.flag("ack_lease_invalid")
        code, out, _ = self.selftest("--wait", "30")
        self.assertEqual((code, out["removed"]), (32, "unconfirmed"))
        self.assertFalse(self.queue_messages()[out["msg_id"]]["acked"])

    def test_selftest_lost_times_out(self) -> None:
        self.flag("selftest_lost")
        code, out, _ = self.selftest("--wait", "1")
        self.assertEqual(code, 30)
        self.assertEqual((out["queue"], out["received"], out["removed"]), (None, None, None))

    def test_submissions_are_never_copied_by_the_selftest_trace(self) -> None:
        self.push(make_envelope(), "m1")
        self.fetch()
        self.assertEqual(list(self.intake_dir("state/selftest").iterdir()), [])

    def test_db_role_password_is_sent_only_as_a_scram_verifier(self) -> None:
        (self.root / "etc/credstore.encrypted/legatto-db-publisher").unlink()
        code, out, err = self.tool("legatto-intake", "db-role", "--role", "legatto_publisher")
        self.assertEqual((code, out["changed"]), (0, True), err)
        stored = (self.root / "etc/credstore.encrypted/legatto-db-publisher").read_bytes()
        password = stored[len(b"FAKE-CREDS\n"):].decode()
        self.assertRegex(password, r"^[0-9a-f]{64}$")
        call = self.jsonl("db_exec.jsonl")[0]
        self.assertEqual(call["argv"][:3], ["exec", "-i", "supabase-db"])
        self.assertNotIn(password, json.dumps(call))
        verifier = call["sql"].split("PASSWORD '")[1].split("'")[0]
        _, rest = verifier.split("$", 1)
        iterations_salt, _keys = rest.split("$")
        salt = base64.b64decode(iterations_salt.split(":")[1])
        self.assertEqual(scram_verifier(password, salt), verifier)
        self.assertIn("SET log_statement = 'none'", call["sql"])
        # Idempotent: same password -> nothing sent.
        code, out, _ = self.tool("legatto-intake", "db-role", "--role", "legatto_publisher")
        self.assertEqual((code, out["changed"]), (0, False))
        self.assertEqual(len(self.jsonl("db_exec.jsonl")), 1)

    def test_db_role_missing_role_is_a_precondition(self) -> None:
        (self.state / "db_roles.json").write_text("[]")
        code, out, _ = self.tool("legatto-intake", "db-role", "--role", "legatto_intake")
        self.assertEqual(code, 4)


if __name__ == "__main__":
    unittest.main()
