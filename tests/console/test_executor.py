"""legatto-console-exec: spool rules, TOTP anti-replay, every request type, pruning, setup and emergency account."""

import contextlib
import io
import json
import os
import subprocess
import unittest
from pathlib import Path

import harness
from harness import OFFICE_IP, STAFF_IP, TreeCase
from legatto_console import contract, crypto, executor, store


def listing(path):
    return sorted(os.listdir(path))


class SpoolRules(TreeCase):
    def test_valid_request_result_archive_audit(self):
        req = self.tree.request("breakglass.disable", {})
        res = self.tree.run(req)
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual((res["v"], res["id"], res["type"], res["sensitive"]), (1, req["id"], "breakglass.disable", False))
        self.assertIsInstance(res["audit_seq"], int)
        results = self.tree.p(contract.REQUESTS_RESULTS)
        st = os.stat(os.path.join(results, req["id"] + ".json"))
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (0, self.tree.gid, 0o640))
        self.assertEqual(listing(self.tree.p(contract.REQUESTS_INCOMING)), [])
        self.assertEqual(listing(self.tree.p(contract.REQUESTS_PROCESSING)), [])
        archived = store.read_json(os.path.join(self.tree.p(contract.REQUESTS_ARCHIVE), req["id"] + ".json"))
        self.assertNotIn("auth", archived)
        self.assertEqual(archived["executor"]["status"], "ok")
        self.assertEqual(archived["executor"]["node"], "biuro-laptop")
        entry = [e for e in self.tree.audit_entries() if e["event"] == "console.request"][-1]
        self.assertEqual(entry["actor"], {"kind": "office-admin", "id": "szef", "ip": OFFICE_IP, "node": "biuro-laptop"})
        self.assertEqual(entry["node"], "biuro-laptop")
        self.assertEqual(entry["params"]["status"], "ok")
        self.assertNotIn("auth", json.dumps(entry))
        call = [c for c in self.tree.calls(contract.CLI_BREAKGLASS) if c["argv"][0] == "disable"][-1]
        self.assertEqual(call["argv"][:2], ["disable", "--actor"])
        self.assertEqual(json.loads(call["argv"][2])["id"], "szef")

    def test_stale_and_future_timestamps(self):
        for delta in (-121, 121, -3600):
            with self.subTest(delta=delta):
                self.tree.forget_step("szef")
                res = self.tree.run(self.tree.request("breakglass.disable", {}, ts=self.tree.now() + delta))
                self.assertEqual((res["status"], res["code"]), ("rejected", "stale"))
        self.tree.forget_step("szef")
        res = self.tree.run(self.tree.request("breakglass.disable", {}, ts=self.tree.now() - 100))
        self.assertEqual(res["status"], "ok")

    def test_duplicate_id_rejected_without_touching_the_first_result(self):
        req = self.tree.request("breakglass.disable", {})
        first = self.tree.run(req)
        archive_before = listing(self.tree.p(contract.REQUESTS_ARCHIVE))
        self.tree.forget_step("szef")
        again = dict(req, auth={"method": "local-totp", "totp": self.tree.totp("szef")})
        self.tree.drop(again)
        self.assertEqual(self.tree.ex.process(once=True), executor.EXIT_REJECTED)
        self.assertEqual(self.tree.result(req["id"]), first)
        self.assertEqual(listing(self.tree.p(contract.REQUESTS_ARCHIVE)), archive_before)
        self.assertEqual(self.tree.audit_entries()[-1]["params"]["code"], "duplicate_id")
        self.assertEqual(len([c for c in self.tree.calls(contract.CLI_BREAKGLASS) if c["argv"][0] == "disable"]), 1)

    def test_id_mismatch_and_bad_names(self):
        req = self.tree.request("breakglass.disable", {})
        other = crypto.new_ulid()
        self.tree.drop(req, name=other + ".json")
        self.tree.ex.process(once=True)
        self.assertEqual(self.tree.result(other)["code"], "bad_id")
        self.tree.drop(self.tree.request("breakglass.disable", {}), name="evil name.json")
        self.tree.drop(b"{}", name="not-an-ulid.json")
        self.tree.ex.process(once=True)
        self.assertEqual(listing(self.tree.p(contract.REQUESTS_INCOMING)), [])
        self.assertTrue(any(n.startswith("invalid-") for n in listing(self.tree.p(contract.REQUESTS_ARCHIVE))))
        self.assertEqual(listing(self.tree.p(contract.REQUESTS_PROCESSING)), [])
        self.assertEqual(self.tree.calls(contract.CLI_BREAKGLASS), [])

    def test_size_json_owner_link_checks(self):
        cases = []
        big = self.tree.request("breakglass.enable", {"hours": 2, "reason": "x" * 500})
        big["params"]["padding"] = "y" * 8192
        cases.append((big, "too_large", None))
        rid = crypto.new_ulid()
        cases.append((b"{not json", "bad_json", rid))
        cases.append((self.tree.request("breakglass.disable", {}), "bad_owner", 0))
        for payload, code, extra in cases:
            with self.subTest(code=code):
                if code == "bad_json":
                    self.tree.drop(payload, name=extra + ".json")
                    target = extra
                elif code == "bad_owner":
                    self.tree.drop(payload, owner=extra)
                    target = payload["id"]
                else:
                    self.tree.drop(payload)
                    target = payload["id"]
                self.tree.ex.process(once=True)
                self.assertEqual(self.tree.result(target)["code"], code)
        # symlink to a root-only file and a hard link are refused
        secret = self.tree.p("/etc/shadow-test")
        with open(secret, "w") as handle:
            handle.write('{"v":1}')
        link_id = crypto.new_ulid()
        os.symlink(secret, os.path.join(self.tree.p(contract.REQUESTS_INCOMING), link_id + ".json"))
        hard_id = crypto.new_ulid()
        hard_src = self.tree.drop(self.tree.request("breakglass.disable", {}, rid=hard_id))
        os.link(hard_src, self.tree.p("/hardlink-copy"))
        self.tree.ex.process(once=True)
        self.assertEqual(self.tree.result(link_id)["code"], "bad_file")
        self.assertEqual(self.tree.result(hard_id)["code"], "bad_file")
        self.assertEqual(self.tree.calls(contract.CLI_BREAKGLASS), [])

    def test_unknown_or_disabled_user(self):
        res = self.tree.run(self.tree.request("breakglass.disable", {}, user="nikt", totp="123456"))
        self.assertEqual(res["code"], "unknown_user")
        doc = self.tree.ex.users_doc()
        doc["users"]["anna"]["enabled"] = False
        self.tree.ex.save_users(doc)
        res = self.tree.run(self.tree.request("breakglass.disable", {}, user="anna"))
        self.assertEqual(res["code"], "unknown_user")
        entry = self.tree.audit_entries()[-2]
        self.assertEqual(entry["actor"]["kind"], "system")  # unknown login is not trusted as actor

    def test_interrupted_and_abandoned_files(self):
        rid = crypto.new_ulid()
        with open(os.path.join(self.tree.p(contract.REQUESTS_PROCESSING), rid + ".json"), "w") as handle:
            handle.write("{}")
        tmp = os.path.join(self.tree.p(contract.REQUESTS_INCOMING), crypto.new_ulid() + ".json.tmp")
        with open(tmp, "w") as handle:
            handle.write("{}")
        os.utime(tmp, (1, 1))
        self.tree.ex.process()
        self.assertEqual(self.tree.result(rid)["code"], "interrupted")
        self.assertFalse(os.path.exists(tmp))
        self.assertEqual(listing(self.tree.p(contract.REQUESTS_PROCESSING)), [])

    def test_layout_is_enforced(self):
        incoming = self.tree.p(contract.REQUESTS_INCOMING)
        os.chmod(incoming, 0o777)
        with self.assertRaises(executor.Fatal) as ctx:
            self.tree.ex.process()
        self.assertEqual(ctx.exception.code, executor.EXIT_PRECOND)
        os.chmod(incoming, 0o730)
        os.chown(self.tree.p(contract.REQUESTS_ARCHIVE), self.tree.uid, 0)
        self.assertIn(contract.REQUESTS_ARCHIVE, " ".join(executor.layout_problems()))
        os.chown(self.tree.p(contract.REQUESTS_ARCHIVE), 0, 0)
        self.assertEqual(executor.layout_problems(), [])


class ConsoleUserPermissions(TreeCase):
    """What the unprivileged panel user can and cannot do in the spool (CONTRACT §4.3)."""

    def as_console(self, code):
        script = "import os,sys\n" + code
        return subprocess.run(["setpriv", "--reuid", contract.CONSOLE_USER, "--regid", contract.CONSOLE_GROUP,
                               "--init-groups", "python3", "-I", "-c", script], capture_output=True, text=True,
                              check=False)

    def test_spool_permissions(self):
        rid = crypto.new_ulid()
        res = self.tree.run(self.tree.request("breakglass.disable", {}))
        p = self.tree.p
        probe = f"""
def can(fn):
    try:
        fn(); return "yes"
    except OSError:
        return "no"
inc = {p(contract.REQUESTS_INCOMING)!r}
out = {{
 "write_incoming": can(lambda: open(os.path.join(inc, "{rid}.json.tmp"), "x").close()),
 "rename_incoming": can(lambda: os.rename(os.path.join(inc, "{rid}.json.tmp"), os.path.join(inc, "{rid}.json"))),
 "list_incoming": can(lambda: os.listdir(inc)),
 "read_results": can(lambda: open(os.path.join({p(contract.REQUESTS_RESULTS)!r}, "{res['id']}.json")).read()),
 "write_results": can(lambda: open(os.path.join({p(contract.REQUESTS_RESULTS)!r}, "x.json"), "x").close()),
 "list_processing": can(lambda: os.listdir({p(contract.REQUESTS_PROCESSING)!r})),
 "list_archive": can(lambda: os.listdir({p(contract.REQUESTS_ARCHIVE)!r})),
 "list_auth": can(lambda: os.listdir({p(contract.CONSOLE_AUTH)!r})),
 "read_seed": can(lambda: open(os.path.join({p(contract.CONSOLE_TOTP_SEEDS)!r}, "szef")).read()),
 "read_users": can(lambda: open({p(contract.CONSOLE_USERS)!r}).read()),
 "write_users": can(lambda: open({p(contract.CONSOLE_USERS)!r}, "a").close()),
}}
print(" ".join(f"{{k}}={{v}}" for k, v in sorted(out.items())))
"""
        proc = self.as_console(probe)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = dict(item.split("=") for item in proc.stdout.split())
        self.assertEqual(result, {
            "write_incoming": "yes", "rename_incoming": "yes", "list_incoming": "no", "read_results": "yes",
            "write_results": "no", "list_processing": "no", "list_archive": "no", "list_auth": "no",
            "read_seed": "no", "read_users": "yes", "write_users": "no"})
        # the file the panel user created is processed (owner check passes) and rejected only for its content
        self.tree.ex.process(once=True)
        self.assertEqual(self.tree.result(rid)["code"], "bad_json")


class Totp(TreeCase):
    def test_anti_replay_and_lockout(self):
        code = self.tree.totp("szef")
        self.assertEqual(self.tree.run(self.tree.request("breakglass.disable", {}, totp=code))["status"], "ok")
        replay = self.tree.run(self.tree.request("breakglass.disable", {}, totp=code))
        self.assertEqual(replay["code"], "totp_replay")
        older = self.tree.run(self.tree.request("breakglass.disable", {}, totp=self.tree.totp("szef", -1)))
        self.assertEqual(older["code"], "totp_replay")
        newer = self.tree.run(self.tree.request("breakglass.disable", {}, totp=self.tree.totp("szef", 1)))
        self.assertEqual(newer["status"], "ok")
        step_file = os.path.join(self.tree.p(contract.CONSOLE_AUTH), "szef.step")
        self.assertEqual(int(Path(step_file).read_text()), crypto.totp_step(self.tree.now()) + 1)
        self.assertEqual(os.stat(step_file).st_mode & 0o777, 0o600)

    def test_wrong_codes_lock_the_account_for_a_while(self):
        good = self.tree.totp("szef")
        wrong = "000000" if good != "000000" else "111111"
        for _ in range(executor.TOTP_FAIL_LIMIT):
            self.assertEqual(self.tree.run(self.tree.request("breakglass.disable", {}, totp=wrong))["code"], "bad_totp")
        self.assertEqual(self.tree.run(self.tree.request("breakglass.disable", {}, totp=good))["code"], "totp_locked")
        self.tree.clock_offset = executor.TOTP_FAIL_WINDOW + 1
        self.assertEqual(self.tree.run(self.tree.request("breakglass.disable", {}))["status"], "ok")

    def test_login_success_and_failure_are_audited(self):
        res = self.tree.run(self.tree.request("console.login", {}))
        self.assertEqual((res["status"], res["data"]["must_change"]), ("ok", False))
        self.assertEqual(self.tree.audit_entries()[-1]["event"], "console.login")
        bad = "999999" if self.tree.totp("szef") != "999999" else "888888"
        res = self.tree.run(self.tree.request("console.login", {}, totp=bad))
        self.assertEqual(res["status"], "rejected")
        self.assertEqual(self.tree.audit_entries()[-1]["event"], "console.login_failed")
        entries = json.dumps(self.tree.audit_entries())
        self.assertNotIn(bad, entries)
        self.assertNotIn('"auth"', entries)


class Handlers(TreeCase):
    def call(self, rtype, params, **kw):
        self.tree.forget_step(kw.get("user", "szef"))
        return self.tree.run(self.tree.request(rtype, params, **kw))

    def last_argv(self, tool):
        return self.tree.calls(tool)[-1]["argv"]

    def test_breakglass(self):
        self.tree.fake(contract.CLI_BREAKGLASS, {"enable": {"rc": 0, "stdout": {
            "window_id": "w1", "started_at": "2026-11-21T10:00:00Z", "expires_at": "2026-11-21T12:00:00Z",
            "policy_asserted": True}}, "disable": {"rc": 20, "stdout": None}})
        res = self.call("breakglass.enable", {"hours": 2, "reason": "Aktualizacja systemu"})
        self.assertEqual((res["status"], res["data"]["window_id"]), ("ok", "w1"))
        self.assertIn("21.11.2026 13:00", res["message"])
        argv = self.last_argv(contract.CLI_BREAKGLASS)
        self.assertEqual(argv[:5], ["enable", "--hours", "2", "--reason", "Aktualizacja systemu"])
        self.assertEqual(argv[-1], "--json")
        audit = [e for e in self.tree.audit_entries() if e["event"] == "console.request"][-1]
        self.assertEqual(audit["params"]["reason"], "Aktualizacja systemu")
        res = self.call("breakglass.disable", {"reason": "Koniec"})
        self.assertEqual(res["code"], "not_active")
        self.assertEqual(self.last_argv(contract.CLI_BREAKGLASS)[:3], ["disable", "--reason", "Koniec"])

    def test_breakglass_policy_failure_says_whether_the_window_is_open(self):
        # Exit 21 after the policy and the nft window sets were applied: the window is open.
        self.tree.fake(contract.CLI_BREAKGLASS, {"enable": {"rc": 21, "stdout": {
            "window_id": "w1", "started_at": "2026-11-21T10:00:00Z", "expires_at": "2026-11-21T12:00:00Z",
            "policy_asserted": False, "policy": {}}}})
        res = self.call("breakglass.enable", {"hours": 2, "reason": "Aktualizacja systemu"})
        self.assertEqual((res["status"], res["code"]), ("error", "policy_assert_failed"))
        self.assertIn("21.11.2026 13:00", res["message"])
        self.assertNotIn("odcięty", res["message"])
        # Exit 21 because the policy could not be applied: the tool closed the window again.
        self.tree.fake(contract.CLI_BREAKGLASS, {"enable": {"rc": 21, "stdout": {
            "error": "policy could not be applied", "window_id": "w2", "closed_at": "2026-11-21T10:00:05Z",
            "close_reason": "error", "sets_cut": True}}})
        res = self.call("breakglass.enable", {"hours": 2, "reason": "Aktualizacja systemu"})
        self.assertEqual((res["status"], res["code"]), ("error", "policy_apply_failed"))
        self.assertIn("pozostaje odcięty", res["message"])
        # ... but nft took neither the idle sets nor the flush (or an older tool did not say): no promise.
        for stdout in ({"error": "policy could not be applied", "window_id": "w3", "close_reason": "error",
                        "sets_cut": False},
                       {"error": "policy could not be applied", "window_id": "w4", "close_reason": "error"}):
            with self.subTest(sets_cut=stdout.get("sets_cut")):
                self.tree.fake(contract.CLI_BREAKGLASS, {"enable": {"rc": 21, "stdout": stdout}})
                res = self.call("breakglass.enable", {"hours": 2, "reason": "Aktualizacja systemu"})
                self.assertEqual((res["status"], res["code"]), ("error", "policy_apply_failed"))
                self.assertNotIn("pozostaje odcięty", res["message"])
                self.assertIn("nie udało się potwierdzić odcięcia", res["message"])

    def test_update_family(self):
        sha = "a" * 64
        self.tree.fake(contract.CLI_UPDATE, {
            "approve": {"rc": 0, "stdout": {"ok": True, "code": "approved", "message": "Zatwierdzono 1.5.0.", "data": {}}},
            "reject": {"rc": 10, "stdout": {"ok": False, "code": "not_pending", "message": "Brak.", "data": {}}},
            "rollback": {"rc": 13, "stdout": None},
            "autosecurity": {"rc": 4, "stdout": {"ok": False, "code": "policy_forbids", "message": "Polityka.",
                                                  "data": {}}}})
        res = self.call("update.approve", {"release": "1.5.0", "manifest_sha256": sha,
                                           "not_before": "2026-11-22T22:00:00Z"})
        self.assertEqual((res["status"], res["message"]), ("ok", "Zatwierdzono 1.5.0."))
        self.assertEqual(self.last_argv(contract.CLI_UPDATE)[:7], ["approve", "--release", "1.5.0", "--manifest-sha256",
                                                                   sha, "--not-before", "2026-11-22T22:00:00Z"])
        self.assertEqual(self.call("update.reject", {"release": "1.5.0", "manifest_sha256": sha})["code"],
                         "not_pending")
        self.assertEqual(self.call("update.rollback", {"to": "1.4.0"})["code"], "rollback_reverted")
        self.assertEqual(self.last_argv(contract.CLI_UPDATE)[:3], ["rollback", "--to", "1.4.0"])
        res = self.call("update.autosecurity", {"enabled": True})
        self.assertEqual((res["status"], res["code"]), ("rejected", "policy_forbids"))
        self.assertEqual(self.last_argv(contract.CLI_UPDATE)[:3], ["autosecurity", "--enabled", "true"])

    def test_update_approve_install_now(self):
        sha = "b" * 64
        self.tree.fake(contract.CLI_UPDATE, {"approve": {"rc": 0, "stdout": {"ok": True, "code": "approved",
                                                                              "data": {"install_now": True}}}})
        res = self.call("update.approve", {"release": "1.6.0", "manifest_sha256": sha, "install_now": True})
        self.assertEqual((res["status"], res["code"]), ("ok", "approved"))
        self.assertIn("bez czekania na okno nocne", res["message"])
        self.assertIn("opóźnieniu kanału", res["message"])
        argv = self.last_argv(contract.CLI_UPDATE)
        self.assertEqual(argv[:6], ["approve", "--release", "1.6.0", "--manifest-sha256", sha, "--install-now"])
        self.assertNotIn("--not-before", argv)
        self.assertTrue(self.tree.audit_entries()[-1]["params"]["install_now"])
        # install_now false is the default path: no flag, the install waits for the night window
        self.call("update.approve", {"release": "1.6.0", "manifest_sha256": sha, "install_now": False})
        self.assertNotIn("--install-now", self.last_argv(contract.CLI_UPDATE))
        calls = len(self.tree.calls(contract.CLI_UPDATE))
        res = self.call("update.approve", {"release": "1.6.0", "manifest_sha256": sha, "install_now": True,
                                           "not_before": "2026-11-22T22:00:00Z"})
        self.assertEqual((res["status"], res["code"]), ("rejected", "bad_params"))
        res = self.call("update.approve", {"release": "1.6.0", "manifest_sha256": sha, "install_now": "true"})
        self.assertEqual((res["status"], res["code"]), ("rejected", "bad_params"))
        self.assertEqual(len(self.tree.calls(contract.CLI_UPDATE)), calls)

    def test_device_revoke_forgets_the_owner(self):
        self.tree.fake(contract.CLI_TAILNET, {
            "revoke": {"rc": 0, "stdout": {"node_id": "7", "name": "anna-telefon"}},
            "nodes": {"rc": 0, "stdout": {"nodes": [
                {"id": "1", "name": "srv", "user": "tagged-devices", "tags": ["tag:server"], "ip4": "100.64.0.1",
                 "ip6": "fd7a:115c:a1e0::1", "online": True, "last_seen": None, "expiry": None},
                {"id": "7", "name": "anna-telefon", "user": "tagged-devices", "tags": ["tag:office-device"],
                 "ip4": "100.64.0.7", "ip6": "fd7a:115c:a1e0::7", "online": False,
                 "last_seen": "2026-11-21T09:00:00Z", "expiry": None, "auth_key_id": "3"}]}}})
        doc = self.tree.ex.people_doc()
        doc["people"]["anna"] = self.tree.ex.new_person("anna", "Anna Nowak", None, "administrator", True, None, "szef")
        doc["people"]["anna"]["devices"]["7"] = {"kind": "android", "label": "", "added_at": "x", "method": "key"}
        self.tree.ex.save_people(doc)
        self.tree.ex.refresh_snapshot()
        self.assertEqual(self.call("device.revoke", {"node_id": "1"})["code"], "server_node")
        res = self.call("device.revoke", {"node_id": "7"})
        self.assertEqual((res["status"], res["data"]["name"]), ("ok", "anna-telefon"))
        self.assertEqual(self.tree.ex.people_doc()["people"]["anna"]["devices"], {})

    def test_features(self):
        res = self.call("features.set", {"feature": "ics", "enabled": True, "ics_hosts": ["kalendarz.example.pl"]})
        self.assertEqual(res["status"], "ok")
        doc = store.read_json(self.tree.p(contract.FEATURES))
        self.assertTrue(doc["features"]["ics"])
        self.assertEqual(doc["ics_hosts"], ["kalendarz.example.pl"])
        self.assertEqual(set(doc), {"v", "updated_at", "features", "ics_hosts", "ai_providers", "newsletter_providers"})
        self.assertEqual(doc["v"], 2)
        st = os.stat(self.tree.p(contract.FEATURES))
        self.assertEqual((st.st_gid, st.st_mode & 0o777), (self.tree.gid, 0o640))
        self.assertEqual(self.last_argv(contract.CLI_EGRESS)[:2], ["apply", "--actor"])
        res = self.call("features.set", {"feature": "ai", "enabled": True, "ai_providers": ["mistral"]})
        self.assertEqual(res["status"], "ok")
        doc = store.read_json(self.tree.p(contract.FEATURES))
        self.assertEqual((doc["features"]["ai"], doc["ai_providers"], doc["ics_hosts"]),
                         (True, ["mistral"], ["kalendarz.example.pl"]))
        audit = [e for e in self.tree.audit_entries() if e.get("params", {}).get("feature") == "ai"]
        self.assertEqual(audit[-1]["params"]["ai_providers"], ["mistral"])
        # Turning a feature off keeps the choice for the next time; egress opens nothing while it is off.
        self.assertEqual(self.call("features.set", {"feature": "ai", "enabled": False})["status"], "ok")
        doc = store.read_json(self.tree.p(contract.FEATURES))
        self.assertEqual((doc["features"]["ai"], doc["ai_providers"]), (False, ["mistral"]))
        before = Path(self.tree.p(contract.FEATURES)).read_bytes()
        self.tree.fake(contract.CLI_EGRESS, {"apply": {"rc": 42, "stdout": None}})
        res = self.call("features.set", {"feature": "newsletter", "enabled": True,
                                         "newsletter_providers": ["getresponse", "resend"]})
        self.assertEqual(res["code"], "egress_invalid")
        self.assertEqual(Path(self.tree.p(contract.FEATURES)).read_bytes(), before)  # rolled back

    def test_features_file_of_contract_1(self):
        self.tree.write_json(contract.FEATURES, {"v": 1, "features": {"getresponse": True}, "ics_hosts": []},
                             mode=0o640, gid=self.tree.gid)
        res = self.call("features.set", {"feature": "push", "enabled": True})
        self.assertEqual((res["status"], res["code"]), ("error", "precondition"))
        self.assertEqual(self.tree.calls(contract.CLI_EGRESS), [])

    def test_recovery_pack_and_pruning(self):
        res = self.call("recovery.generate", {})
        self.assertEqual((res["status"], res["sensitive"]), ("ok", True))
        recovery = self.tree.p(contract.RECOVERY_DIR)
        self.assertTrue(os.path.exists(os.path.join(recovery, res["data"]["file"])))
        self.assertNotIn(res["data"]["password"], json.dumps(self.tree.audit_entries()))
        plain = self.call("breakglass.disable", {})
        self.tree.ex.prune()
        self.assertIsNotNone(self.tree.result(res["id"]))
        self.tree.clock_offset = contract.SENSITIVE_RESULT_TTL_SECONDS - 30
        self.tree.ex.prune()
        self.assertIsNotNone(self.tree.result(res["id"]))
        self.tree.clock_offset = contract.SENSITIVE_RESULT_TTL_SECONDS + 1
        self.tree.ex.prune()
        self.assertIsNone(self.tree.result(res["id"]))
        self.assertEqual(os.listdir(recovery), [])
        self.assertIsNotNone(self.tree.result(plain["id"]))  # non-sensitive results stay
        self.tree.clock_offset = contract.ARCHIVE_RETENTION_DAYS * 86400 + 1
        archive = self.tree.p(contract.REQUESTS_ARCHIVE)
        for name in os.listdir(archive):
            os.utime(os.path.join(archive, name), (self.tree.now() - contract.ARCHIVE_RETENTION_DAYS * 86400 - 2,) * 2)
        self.tree.ex.prune()
        self.assertIsNone(self.tree.result(plain["id"]))
        self.assertEqual(os.listdir(archive), [])

    def test_recovery_pack_outside_its_directory_is_refused(self):
        self.tree.fake(contract.CLI_RECOVERY_PACK, {"generate": {"rc": 0, "stdout": {
            "file": "/etc/shadow", "password": "x", "sha256": "0" * 64, "bytes": 1}}})
        self.assertEqual(self.call("recovery.generate", {})["code"], "tool_output")

    def test_recovery_pack_is_one_time_after_confirmation(self):
        res = self.call("recovery.generate", {})
        sha = res["data"]["sha256"]
        recovery = self.tree.p(contract.RECOVERY_DIR)
        self.assertEqual(self.call("recovery.confirm", {"sha256": "f" * 64})["code"], "recovery_unknown")
        self.assertTrue(os.listdir(recovery))  # a wrong hash confirms nothing and keeps the files
        ok = self.call("recovery.confirm", {"sha256": sha})
        self.assertEqual(ok["status"], "ok", ok)
        self.assertEqual(os.listdir(recovery), [])  # files and the passphrase result are gone at once
        self.assertIsNone(self.tree.result(res["id"]))
        state = store.read_json(self.tree.p(contract.RECOVERY_STATE_FILE))
        self.assertEqual((state["state"], state["confirmed_by"]), ("confirmed", "szef"))
        calls = len(self.tree.calls(contract.CLI_RECOVERY_PACK))
        again = self.call("recovery.generate", {})
        self.assertEqual((again["status"], again["code"]), ("rejected", "recovery_confirmed"))
        self.assertEqual(len(self.tree.calls(contract.CLI_RECOVERY_PACK)), calls)  # the tool never ran
        self.assertEqual(self.call("recovery.confirm", {"sha256": sha})["code"], "recovery_confirmed")
        self.tree.ex.recovery_reset({"kind": "vendor", "id": "v-jan"})
        self.assertEqual(self.call("recovery.generate", {})["status"], "ok")
        events = [e["event"] for e in self.tree.audit_entries()]
        self.assertIn("console.recovery.confirm", events)
        self.assertIn("console.recovery.reset", events)

    def test_lockdown_and_black_box(self):
        self.tree.fake(contract.CLI_LOCKDOWN, {"enable": {"rc": 0, "stdout": {
            "mode": "lockdown", "since": "2026-12-01T10:00:00Z", "sessions_revoked": 4, "breakglass_closed": True,
            "message": "Blokada włączona."}}, "disable": {"rc": 21, "stdout": None},
            "blackbox": {"rc": 22, "stdout": None}})
        res = self.call("lockdown.enable", {"reason": "Podejrzenie phishingu"})
        self.assertEqual((res["status"], res["data"]["sessions_revoked"]), ("ok", 4))
        argv = self.last_argv(contract.CLI_LOCKDOWN)
        self.assertEqual(argv[:3], ["enable", "--reason", "Podejrzenie phishingu"])
        self.assertEqual(argv[-1], "--json")
        self.assertEqual(self.call("lockdown.disable", {})["code"], "blackbox")
        self.assertEqual(self.last_argv(contract.CLI_LOCKDOWN)[:2], ["disable", "--actor"])
        calls = len(self.tree.calls(contract.CLI_LOCKDOWN))
        wrong = self.call("lockdown.blackbox", {"office": "inne-biuro", "reason": "Atak w toku na serwer"})
        self.assertEqual(wrong["code"], "bad_confirmation")
        self.assertEqual(len(self.tree.calls(contract.CLI_LOCKDOWN)), calls)  # the slug is checked before the tool
        res = self.call("lockdown.blackbox", {"office": "example", "reason": "Atak w toku na serwer"})
        self.assertEqual(res["code"], "blackbox_unavailable")
        self.assertEqual(self.last_argv(contract.CLI_LOCKDOWN)[:5],
                         ["blackbox", "--office", "example", "--reason", "Atak w toku na serwer"])
        audit = [e for e in self.tree.audit_entries() if e["event"] == "console.request"][-1]
        self.assertEqual((audit["params"]["office"], audit["params"]["reason"]), ("example", "Atak w toku na serwer"))

    def test_black_box_stops_every_request_without_using_the_code(self):
        self.tree.write_json(contract.STATUS_DIR + "/lockdown.json", {
            "v": 1, "component": "lockdown", "ts": "2026-12-01T10:00:00Z", "ok": False, "mode": "blackbox"})
        code = self.tree.totp("szef")
        for rtype, params in (("console.login", {}), ("lockdown.disable", {}), ("export.start", {})):
            with self.subTest(rtype=rtype):
                res = self.tree.run(self.tree.request(rtype, params, totp=code))
                self.assertEqual((res["status"], res["code"]), ("rejected", "blackbox"))
        self.assertEqual(self.tree.calls(contract.CLI_LOCKDOWN), [])
        self.assertFalse(os.path.exists(os.path.join(self.tree.p(contract.CONSOLE_AUTH), "szef.step")))

    def test_export_start_uses_the_request_id(self):
        self.tree.fake(contract.CLI_EXPORT, {"start": {"rc": 20, "stdout": None}})
        self.assertEqual(self.call("export.start", {})["code"], "export_running")
        self.tree.fake(contract.CLI_EXPORT, {"start": {"rc": 0, "stdout": {"id": "x", "state": "running"}}})
        res = self.call("export.start", {})
        self.assertEqual((res["status"], res["data"]["export_id"]), ("ok", res["id"]))
        self.assertEqual(self.last_argv(contract.CLI_EXPORT)[:3], ["start", "--id", res["id"]])

    def test_onboarding_needs_contacts_recovery_pack_and_posel(self):
        self.tree.fake(contract.CLI_STACK, {"crm-accounts list": {"rc": 0, "stdout": {
            "ok": True, "accounts": [], "resend": False, "posel_configured": False}}})
        self.assertEqual(self.call("console.onboarding", {})["code"], "onboarding_incomplete")
        person = {"name": "Anna Nowak", "email": "anna@example.pl", "phone": ""}
        self.call("contacts.set", {"primary": person})
        res = self.call("console.onboarding", {})
        self.assertIn("pakiet", res["message"])
        self.tree.ex.write_console_file(self.tree.p(contract.RECOVERY_STATE_FILE), {"v": 1, "state": "confirmed"})
        res = self.call("console.onboarding", {})
        self.assertIn("Posła", res["message"])
        self.tree.fake(contract.CLI_STACK, {"crm-accounts list": {"rc": 0, "stdout": {
            "ok": True, "accounts": [], "resend": False, "posel_configured": True}}})
        self.assertFalse(os.path.exists(self.tree.p(contract.ONBOARDING_FILE)))
        self.assertEqual(self.call("console.onboarding", {})["status"], "ok")
        st = os.stat(self.tree.p(contract.ONBOARDING_FILE))
        self.assertEqual((st.st_gid, st.st_mode & 0o777), (self.tree.gid, 0o640))
        self.assertEqual(store.read_json(self.tree.p(contract.ONBOARDING_FILE))["completed_by"], "szef")

    def test_tool_failures_map_to_codes(self):
        for rc, status, code in ((2, "rejected", "bad_args"), (3, "error", "busy"), (4, "error", "precondition"),
                                 (1, "error", "tool_failed")):
            with self.subTest(rc=rc):
                self.tree.fake(contract.CLI_BREAKGLASS, {"disable": {"rc": rc, "stdout": None}})
                res = self.call("breakglass.disable", {})
                self.assertEqual((res["status"], res["code"]), (status, code))
        os.unlink(contract.tool(contract.CLI_BREAKGLASS))
        self.assertEqual(self.call("breakglass.disable", {})["code"], "tool_missing")

    def test_contacts(self):
        person = {"name": "Anna Nowak", "email": "anna@example.pl", "phone": "+48 600 100 200"}
        res = self.call("contacts.set", {"primary": person, "iod": person, "notes": "Wyznaczony IOD"})
        self.assertEqual(res["status"], "ok")
        doc = store.read_json(self.tree.p(contract.INCIDENT_CONTACTS))
        self.assertEqual((doc["v"], doc["primary"], doc["secondary"]), (1, person, None))
        audit = json.dumps(self.tree.audit_entries())
        self.assertNotIn("anna@example.pl", audit)
        self.assertIn("console.contacts.set", audit)

    def test_console_accounts(self):
        self.tree.add_user("jan.kowalski", must_change=True)
        seed = os.path.join(self.tree.p(contract.CONSOLE_TOTP_SEEDS), "jan.kowalski")
        self.assertEqual(os.stat(seed).st_mode & 0o777, 0o400)
        # the new user changes the password himself: must_change cleared
        new_hash = crypto.scrypt_hash("nowe-dlugie-haslo")
        res = self.call("console.user.password", {"login": "jan.kowalski", "scrypt": new_hash}, user="jan.kowalski")
        self.assertEqual(res["status"], "ok")
        self.assertFalse(self.tree.ex.users_doc()["users"]["jan.kowalski"]["must_change"])
        # an admin sets a temporary password for somebody else: must_change set again
        self.call("console.user.password", {"login": "jan.kowalski", "scrypt": new_hash})
        self.assertTrue(self.tree.ex.users_doc()["users"]["jan.kowalski"]["must_change"])
        weak = crypto.scrypt_hash("x", n=2 ** 12)
        self.assertEqual(self.call("console.user.password", {"login": "anna", "scrypt": weak})["code"], "weak_hash")
        old_seed = Path(seed).read_text()
        res = self.call("console.user.reset_totp", {"login": "jan.kowalski"})
        self.assertEqual(res["status"], "ok")
        self.assertNotEqual(Path(seed).read_text(), old_seed)
        self.tree.ex.emergency_credentials({"kind": "system", "id": "legatto-recovery-pack"})
        self.assertEqual(self.call("console.user.reset_totp", {"login": contract.EMERGENCY_LOGIN})["code"],
                         "reserved_login")
        events = [e["event"] for e in self.tree.audit_entries()]
        for event in ("console.user.password", "console.user.reset_totp", "console.user.emergency_rotate"):
            self.assertIn(event, events)


LINK = ("https://app.example.pl/auth/v1/verify?token=0f1e2d3c4b5a69788796a5b4c3d2e1f0&type=invite"
        "&redirect_to=https%3A%2F%2Fapp.example.pl%2Flogin")
CRM_ID = "6b1f0000-0000-4000-8000-000000000001"
OTHER_ID = "6b1f0000-0000-4000-8000-000000000002"


def node(ident, user, tags=(), key_id=None, online=True):
    return {"id": str(ident), "name": f"n{ident}", "user": user, "tags": list(tags), "ip4": f"100.64.0.{ident}",
            "ip6": f"fd7a:115c:a1e0::{ident}", "online": online, "last_seen": "2026-12-09T10:00:00Z", "expiry": None,
            "auth_key_id": key_id}


class People(TreeCase):
    """„Osoby”: one request per person change, results per system, secrets only in the sensitive result."""

    ADD = {"login": "kasia.mazur", "full_name": "Katarzyna Mazur", "email": "kasia@example.pl",
           "role": "administrator", "panel": True, "device": "android", "device_label": "telefon",
           "key_ttl": "24h", "send_email": False}

    def setUp(self):
        super().setUp()
        self.tree.write_json(contract.STAFF_FILE, {"v": 1, "staff": []}, mode=0o640, gid=self.tree.gid)
        self.stack({})
        self.tailnet({})

    def call(self, rtype, params, **kw):
        self.tree.forget_step(kw.get("user", "szef"))
        return self.tree.run(self.tree.request(rtype, params, **kw))

    def stack(self, extra):
        behaviour = {"crm-accounts list": {"rc": 0, "stdout": {"ok": True, "accounts": [], "resend": False,
                                                                "posel_configured": True}},
                     "crm-accounts create": {"rc": 0, "stdout": {"ok": True, "id": CRM_ID, "link": LINK,
                                                                  "emailed": False}},
                     "crm-accounts link": {"rc": 0, "stdout": {"ok": True, "id": CRM_ID, "link": LINK,
                                                                "kind": "recovery", "emailed": False}}}
        for cmd in ("disable", "enable", "remove", "set-role", "reset-mfa"):
            behaviour[f"crm-accounts {cmd}"] = {"rc": 0, "stdout": {"ok": True, "id": CRM_ID}}
        behaviour.update(extra)
        self.tree.fake(contract.CLI_STACK, behaviour)

    def tailnet(self, extra, nodes=()):
        behaviour = {"staff-set": {"rc": 0, "stdout": {}},
                     "enroll": {"rc": 0, "stdout": {"kind": "office-device", "user": None, "tags": ["tag:office-device"],
                                                    "key": "hskey-auth-secretkey", "key_id": "41",
                                                    "expires_at": "2026-12-10T10:00:00Z",
                                                    "login_server": "https://vpn.example.pl"}},
                     "nodes": {"rc": 0, "stdout": {"nodes": [node(1, "tagged-devices", ["tag:server"])] + list(nodes)}},
                     "revoke": {"rc": 0, "stdout": {}}, "tag": {"rc": 0, "stdout": {}},
                     "expire-key": {"rc": 0, "stdout": {}}}
        behaviour.update(extra)
        self.tree.fake(contract.CLI_TAILNET, behaviour)

    def argvs(self, tool, first, second=None):
        return [c["argv"] for c in self.tree.calls(tool)
                if c["argv"][0] == first and (second is None or c["argv"][1] == second)]

    def person(self, login, role="pracownik", panel=False, crm_id=CRM_ID, devices=None):
        doc = self.tree.ex.people_doc()
        doc["people"][login] = self.tree.ex.new_person(login, login.title(), f"{login}@example.pl", role, panel,
                                                       crm_id, "szef")
        doc["people"][login]["devices"] = devices or {}
        self.tree.ex.save_people(doc)

    def test_add_creates_everything_with_one_code_and_keeps_secrets_out(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            res = self.call("person.add", self.ADD)
        self.assertEqual((res["status"], res["sensitive"]), ("ok", True), res)
        data = res["data"]
        self.assertEqual((data["crm"]["link"], data["key"]["key"]), (LINK, "hskey-auth-secretkey"))
        self.assertTrue(crypto.scrypt_verify(data["panel"]["initial_password"],
                                             self.tree.ex.users_doc()["users"]["kasia.mazur"]["password"]))
        self.assertTrue(self.tree.ex.users_doc()["users"]["kasia.mazur"]["must_change"])
        self.assertEqual(self.argvs(contract.CLI_STACK, "crm-accounts", "create"),
                         [["crm-accounts", "create", "--email=kasia@example.pl", "--full-name=Katarzyna Mazur",
                           "--role=administrator", "--actor=szef", "--json"]])
        enroll = self.argvs(contract.CLI_TAILNET, "enroll")[0]
        self.assertEqual(enroll[:7], ["enroll", "--kind", "office-device", "--login", "kasia.mazur", "--ttl", "24h"])
        person = self.tree.ex.people_doc()["people"]["kasia.mazur"]
        self.assertEqual((person["crm_id"], person["role"], person["panel"], person["keys"][0]["key_id"]),
                         (CRM_ID, "administrator", True, "41"))
        st = os.stat(self.tree.p(contract.CONSOLE_PEOPLE))
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (0, self.tree.gid, 0o640))
        audit = json.dumps(self.tree.audit_entries())
        archived = Path(self.tree.p(contract.REQUESTS_ARCHIVE), res["id"] + ".json").read_text()
        for where in (audit, archived, stderr.getvalue(), Path(self.tree.p(contract.CONSOLE_PEOPLE)).read_text()):
            for secret in ("token=", "hskey-auth-secretkey", data["panel"]["initial_password"],
                           data["panel"]["totp_secret"]):
                self.assertNotIn(secret, where)
        self.assertNotIn("kasia@example.pl", audit)
        self.assertNotIn("Katarzyna", audit)
        entry = [e for e in self.tree.audit_entries() if e["event"] == "console.person.add"][-1]
        self.assertEqual((entry["params"]["login"], entry["params"]["role"], entry["params"]["crm_id"]),
                         ("kasia.mazur", "administrator", CRM_ID))
        # the key is recorded; the node that used it belongs to the person after the next snapshot
        self.tailnet({}, nodes=[node(9, "tagged-devices", ["tag:office-device"], key_id="41")])
        self.tree.ex.refresh_snapshot()
        person = self.tree.ex.people_doc()["people"]["kasia.mazur"]
        self.assertEqual((list(person["devices"]), person["keys"]), (["9"], []))
        self.tree.clock_offset = contract.SENSITIVE_RESULT_TTL_SECONDS + 1
        self.tree.ex.prune()
        self.assertIsNone(self.tree.result(res["id"]))
        self.assertEqual(self.call("person.add", self.ADD)["code"], "exists")

    def test_add_staff_with_iphone_waits_for_approval(self):
        params = dict(self.ADD, role="asystent", panel=False, device="iphone", send_email=True)
        res = self.call("person.add", params)
        self.assertEqual((res["status"], res["data"]["key"], res["data"]["panel"]), ("ok", None, None))
        self.assertEqual(self.argvs(contract.CLI_TAILNET, "enroll"), [])
        self.assertIn("--send-email", self.argvs(contract.CLI_STACK, "crm-accounts", "create")[0])
        person = self.tree.ex.people_doc()["people"]["kasia.mazur"]
        self.assertEqual([w["kind"] for w in person["waiting"]], ["iphone"])
        self.assertNotIn("kasia.mazur", self.tree.ex.users_doc()["users"])
        auth_id = "hskey-authreq-" + "a" * 24
        self.tailnet({"approve": {"rc": 0, "stdout": {"node_id": "12", "name": "iPhone Kasi", "user": "kasia.mazur",
                                                      "tags": []}}}, nodes=[node(12, "kasia.mazur")])
        res = self.call("person.device.approve", {"login": "kasia.mazur", "auth_id": auth_id, "device": "iphone",
                                                  "device_label": ""})
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(self.argvs(contract.CLI_TAILNET, "approve")[-1][:7],
                         ["approve", "--auth-id", auth_id, "--login", "kasia.mazur", "--kind", "staff"])
        person = self.tree.ex.people_doc()["people"]["kasia.mazur"]
        self.assertEqual((list(person["devices"]), person["waiting"]), (["12"], []))
        self.assertNotIn(auth_id, json.dumps(self.tree.audit_entries()))
        self.tailnet({"approve": {"rc": 26, "stdout": None}})
        res = self.call("person.device.approve", {"login": "kasia.mazur", "auth_id": auth_id, "device": "iphone",
                                                  "device_label": ""})
        self.assertEqual((res["status"], res["code"]), ("rejected", "unknown_code"))

    def test_add_rolls_back_what_was_done(self):
        self.stack({"crm-accounts create": {"rc": 20, "stdout": {"ok": False, "error": "email_taken",
                                                                 "message": "x", "id": OTHER_ID, "is_active": True}}})
        res = self.call("person.add", self.ADD)
        self.assertEqual((res["status"], res["code"]), ("rejected", "crm_email_taken"))
        staff_sets = self.argvs(contract.CLI_TAILNET, "staff-set")
        self.assertEqual(len(staff_sets), 2)  # added, then taken back
        self.assertNotIn("kasia.mazur", self.tree.ex.people_doc()["people"])
        self.assertNotIn("kasia.mazur", self.tree.ex.users_doc()["users"])
        self.stack({})
        self.tailnet({"enroll": {"rc": 1, "stdout": None}})
        res = self.call("person.add", self.ADD)
        self.assertEqual(res["status"], "error")
        self.assertIn("wycofano", res["message"])
        self.assertEqual(self.argvs(contract.CLI_STACK, "crm-accounts", "remove")[-1][:3],
                         ["crm-accounts", "remove", f"--id={CRM_ID}"])
        self.assertNotIn("kasia.mazur", self.tree.ex.people_doc()["people"])

    def test_add_brings_back_the_account_of_a_former_person(self):
        self.stack({"crm-accounts create": {"rc": 20, "stdout": {"ok": False, "error": "email_taken", "message": "x",
                                                                 "id": OTHER_ID, "is_active": False}},
                    "crm-accounts link": {"rc": 0, "stdout": {"ok": True, "id": OTHER_ID, "link": LINK,
                                                               "kind": "recovery"}}})
        res = self.call("person.add", dict(self.ADD, role="pracownik", panel=False, device="none"))
        self.assertEqual(res["status"], "ok", res)
        cmds = [c["argv"][1] for c in self.tree.calls(contract.CLI_STACK) if c["argv"][1] in ("enable", "set-role", "link")]
        self.assertEqual(cmds, ["enable", "set-role", "link"])
        self.assertEqual(self.tree.ex.people_doc()["people"]["kasia.mazur"]["crm_id"], OTHER_ID)

    def test_posel_only_in_the_first_setup(self):
        posel = dict(self.ADD, login="jan.kowalski", role="posel", panel=False, device="none")
        self.tree.ex.write_console_file(self.tree.p(contract.ONBOARDING_FILE), {"v": 1})
        self.assertEqual(self.call("person.add", posel)["code"], "posel_after_setup")
        os.unlink(self.tree.p(contract.ONBOARDING_FILE))
        self.assertEqual(self.call("person.add", posel)["status"], "ok")
        self.assertEqual(self.call("person.add", dict(posel, login="drugi.posel"))["code"], "posel_exists")

    def test_revoke_everything_reports_each_system_and_can_be_finished(self):
        self.tree.add_user("ewa")
        self.person("ewa", role="administrator", panel=True, devices={"5": {"kind": "android"}})
        self.tree.write_json(contract.STAFF_FILE, {"v": 1, "staff": ["ewa"]}, mode=0o640, gid=self.tree.gid)
        doc = self.tree.ex.people_doc()
        doc["people"]["ewa"]["keys"] = [{"key_id": "77", "kind": "android", "expires_at": "2099-01-01T00:00:00Z"}]
        self.tree.ex.save_people(doc)
        self.tailnet({}, nodes=[node(5, "tagged-devices", ["tag:office-device"]), node(6, "ewa")])
        self.stack({"crm-accounts remove": {"rc": 20, "stdout": {"ok": False, "error": "error", "message": "x"}}})
        res = self.call("person.revoke", {"login": "ewa", "mode": "all"})
        self.assertEqual((res["status"], res["code"]), ("error", "partial"))
        steps = {s["system"]: s["ok"] for s in res["data"]["steps"]}
        self.assertEqual(steps, {"devices": True, "crm": False, "panel": True})
        self.assertEqual(self.argvs(contract.CLI_TAILNET, "revoke")[-1][:3], ["revoke", "--node-id", "5"])
        self.assertEqual(self.argvs(contract.CLI_TAILNET, "expire-key")[-1][:3], ["expire-key", "--key-id", "77"])
        self.assertNotIn("ewa", self.tree.ex.users_doc()["users"])
        self.assertTrue(self.argvs(contract.CLI_TAILNET, "staff-set"))  # ewa leaves the staff list
        person = self.tree.ex.people_doc()["people"]["ewa"]
        self.assertEqual((person["state"], person["unfinished"]), ("removed", ["crm"]))
        self.stack({})
        res = self.call("person.revoke", {"login": "ewa", "mode": "all"})
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(self.tree.ex.people_doc()["people"]["ewa"]["unfinished"], [])
        self.assertEqual(self.call("person.revoke", {"login": "ewa", "mode": "all"})["code"], "removed")

    def test_revoke_limits_and_lost_device(self):
        self.person("szef", role="administrator", panel=True)
        self.person("jan.kowalski", role="posel", crm_id=OTHER_ID)
        self.person("anna", role="administrator", panel=True)
        self.tailnet({}, nodes=[node(8, "jan.kowalski"), node(9, "tagged-devices", ["tag:office-device"])])
        self.assertEqual(self.call("person.revoke", {"login": "szef", "mode": "all"})["code"], "self")
        self.assertEqual(self.call("person.revoke", {"login": "jan.kowalski", "mode": "pause"})["code"], "posel_locked")
        res = self.call("person.revoke", {"login": "jan.kowalski", "mode": "devices", "node_ids": ["8"]})
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(self.call("person.revoke", {"login": "jan.kowalski", "mode": "devices",
                                                     "node_ids": ["9"]})["code"], "not_owned")
        doc = self.tree.ex.users_doc()
        doc["users"]["szef"]["enabled"] = False  # anna would be the last administrator
        self.tree.ex.save_users(doc)
        self.tree.ex.emergency_credentials({"kind": "system", "id": "legatto-recovery-pack"})
        res = self.call("person.revoke", {"login": "anna", "mode": "all"}, user=contract.EMERGENCY_LOGIN)
        self.assertEqual(res["code"], "last_admin")

    def test_pause_and_resume(self):
        self.person("anna", role="administrator", panel=True)
        self.tailnet({})
        res = self.call("person.revoke", {"login": "anna", "mode": "pause"})
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(self.argvs(contract.CLI_STACK, "crm-accounts", "disable")[-1][:3],
                         ["crm-accounts", "disable", f"--id={CRM_ID}"])
        self.assertFalse(self.tree.ex.users_doc()["users"]["anna"]["enabled"])
        self.assertEqual(self.tree.ex.people_doc()["people"]["anna"]["state"], "paused")
        self.assertEqual(self.call("person.crm_link", {"login": "anna", "send_email": False})["code"], "paused")
        res = self.call("person.resume", {"login": "anna"})
        self.assertEqual(res["status"], "ok", res)
        self.assertTrue(self.tree.ex.users_doc()["users"]["anna"]["enabled"])
        self.assertEqual(self.tree.ex.people_doc()["people"]["anna"]["state"], "active")

    def test_role_change_moves_panel_and_devices(self):
        self.person("piotr", role="pracownik")
        self.tailnet({}, nodes=[node(4, "piotr")])
        res = self.call("person.role.set", {"login": "piotr", "role": "administrator"})
        self.assertEqual((res["status"], res["sensitive"]), ("ok", True), res)
        self.assertTrue(res["data"]["panel"]["initial_password"])
        self.assertEqual(self.argvs(contract.CLI_TAILNET, "tag")[-1][:3], ["tag", "--node-id", "4"])
        self.assertEqual(self.argvs(contract.CLI_STACK, "crm-accounts", "set-role")[-1][2:4],
                         [f"--id={CRM_ID}", "--role=administrator"])
        self.assertIn("piotr", self.tree.ex.users_doc()["users"])
        self.tailnet({}, nodes=[node(4, "tagged-devices", ["tag:office-device"])])
        res = self.call("person.role.set", {"login": "piotr", "role": "asystent"})
        self.assertEqual(res["status"], "ok", res)
        self.assertEqual(res["data"]["revoked"], ["4"])
        self.assertNotIn("piotr", self.tree.ex.users_doc()["users"])
        self.assertEqual(self.call("person.role.set", {"login": "piotr", "role": "asystent"})["code"], "same_role")
        self.person("szef", role="administrator", panel=True)
        self.assertEqual(self.call("person.role.set", {"login": "szef", "role": "pracownik"})["code"], "self")

    def test_new_link_import_and_assign(self):
        self.person("anna", role="pracownik")
        res = self.call("person.crm_link", {"login": "anna", "send_email": True})
        self.assertEqual((res["status"], res["sensitive"], res["data"]["kind"]), ("ok", True, "recovery"))
        self.assertEqual(self.argvs(contract.CLI_STACK, "crm-accounts", "link")[-1],
                         ["crm-accounts", "link", f"--id={CRM_ID}", "--send-email", "--actor=szef", "--json"])
        self.assertTrue(self.tree.ex.people_doc()["people"]["anna"]["link_issued_at"])
        # an account from before 0.3.0 joins the list; a device without an owner gets one
        self.stack({"crm-accounts list": {"rc": 0, "stdout": {"ok": True, "resend": True, "posel_configured": True,
                                                               "accounts": [{"id": OTHER_ID, "email": "jan@example.pl",
                                                                             "full_name": "Jan", "role": "posel",
                                                                             "is_active": True, "password_set": True}]}}})
        res = self.call("person.import", {"login": "jan.kowalski", "full_name": "Jan Kowalski", "crm_id": OTHER_ID})
        self.assertEqual(res["status"], "ok", res)
        jan = self.tree.ex.people_doc()["people"]["jan.kowalski"]
        self.assertEqual((jan["role"], jan["email"], jan["crm_id"]), ("posel", "jan@example.pl", OTHER_ID))
        self.assertEqual(self.call("person.import", {"login": "inny", "full_name": "Inny", "crm_id": OTHER_ID})["code"],
                         "crm_linked")
        self.tailnet({}, nodes=[node(3, "tagged-devices", ["tag:office-device"]), node(2, "anna")])
        res = self.call("person.device.assign", {"login": "jan.kowalski", "node_id": "3"})
        self.assertEqual(res["status"], "ok", res)
        self.assertIn("3", self.tree.ex.people_doc()["people"]["jan.kowalski"]["devices"])
        self.assertEqual(self.call("person.device.assign", {"login": "jan.kowalski", "node_id": "2"})["code"], "owned")
        self.assertEqual(self.call("person.device.assign", {"login": "jan.kowalski", "node_id": "1"})["code"],
                         "not_assignable")

    def test_lost_phone_resets_crm_mfa_for_everyone(self):
        self.person("jan.kowalski", role="posel")
        res = self.call("person.crm_reset_mfa", {"login": "jan.kowalski", "send_email": False})
        self.assertEqual((res["status"], res["sensitive"], res["data"]["link"]), ("ok", True, LINK), res)
        cmds = [c["argv"][1:3] for c in self.tree.calls(contract.CLI_STACK) if c["argv"][1] in ("reset-mfa", "link")]
        self.assertEqual(cmds, [["reset-mfa", f"--id={CRM_ID}"], ["link", f"--id={CRM_ID}"]])
        entry = [e for e in self.tree.audit_entries() if e["event"] == "console.person.crm"][-1]
        self.assertEqual(entry["params"]["action"], "reset_mfa")
        self.assertNotIn("token=", json.dumps(self.tree.audit_entries()))
        self.stack({"crm-accounts reset-mfa": {"rc": 20, "stdout": {"ok": False, "error": "error", "message": "x"}}})
        res = self.call("person.crm_reset_mfa", {"login": "jan.kowalski", "send_email": False})
        self.assertNotEqual(res["status"], "ok")
        self.assertNotIn("link", res["data"])

    def test_crm_snapshot_every_few_minutes(self):
        snap = self.tree.ex.refresh_snapshot()
        self.assertEqual((snap["crm"]["ok"], snap["crm"]["posel_configured"]), (True, True))
        asked = len(self.argvs(contract.CLI_STACK, "crm-accounts", "list"))
        self.tree.ex.refresh_snapshot()
        self.assertEqual(len(self.argvs(contract.CLI_STACK, "crm-accounts", "list")), asked)
        self.tree.clock_offset = executor.CRM_SNAPSHOT_SECONDS + 1
        self.stack({"crm-accounts list": {"rc": 4, "stdout": {"ok": False, "error": "unavailable"}}})
        snap = self.tree.ex.refresh_snapshot()
        self.assertEqual((snap["crm"]["ok"], snap["crm"]["posel_configured"]), (False, True))  # last known kept


class SetupAndEmergency(unittest.TestCase):
    def setUp(self):
        if not harness.IS_ROOT:
            self.skipTest("needs root")
        self.tree = harness.ServerTree()

    def tearDown(self):
        self.tree.cleanup()

    def setup_request(self, code, ip=OFFICE_IP, login="szef"):
        params = {"login": login, "display_name": "Szef Biura", "scrypt": crypto.scrypt_hash("haslo szefa biura")}
        return self.tree.request("console.setup", params, user=login, ip=ip,
                                 auth={"method": "setup-code", "code": code})

    def test_first_account_with_one_time_code(self):
        issued = self.tree.ex.setup_code({"kind": "vendor", "id": "v-jan"})
        record = store.read_json(self.tree.p(executor.contract.SETUP_CODE_FILE))
        self.assertNotIn(issued["code"], json.dumps(record))
        self.assertEqual(self.tree.audit_entries()[-1]["event"], "console.user.setup_code")
        self.assertNotIn(issued["code"], json.dumps(self.tree.audit_entries()))
        # not from an office device (vendor in a break-glass window, staff phone)
        res = self.tree.run(self.setup_request(issued["code"], ip=STAFF_IP))
        self.assertEqual(res["code"], "not_office_device")
        res = self.tree.run(self.setup_request(crypto.new_setup_code()))
        self.assertEqual(res["code"], "bad_setup_code")
        res = self.tree.run(self.setup_request(issued["code"]))
        self.assertEqual((res["status"], res["sensitive"]), ("ok", True))
        self.assertTrue(res["data"]["otpauth_uri"].startswith("otpauth://totp/"))
        self.assertFalse(os.path.exists(self.tree.p(executor.contract.SETUP_CODE_FILE)))
        self.assertEqual(self.tree.audit_entries()[-1]["event"], "console.user.setup")
        person = self.tree.ex.people_doc()["people"]["szef"]  # the first administrator is a person too
        self.assertEqual((person["role"], person["panel"], person["crm_id"]), ("administrator", True, None))
        self.assertEqual(person["devices"]["5"]["label"], "biuro-laptop")  # the office device used for the setup
        # the code is single use and a configured panel refuses new codes
        res = self.tree.run(self.setup_request(issued["code"], login="drugi"))
        self.assertEqual(res["code"], "already_configured")
        with self.assertRaises(executor.Fatal):
            self.tree.ex.setup_code({"kind": "vendor", "id": "v-jan"})
        self.assertEqual(self.tree.run(self.tree.request("console.login", {}))["status"], "ok")

    def test_setup_code_expiry_and_brute_force(self):
        issued = self.tree.ex.setup_code({"kind": "vendor", "id": "v-jan"})
        for attempt in range(executor.SETUP_FAIL_LIMIT):
            res = self.tree.run(self.setup_request(crypto.new_setup_code()))
        self.assertEqual(res["code"], "setup_code_destroyed")
        self.assertEqual(self.tree.run(self.setup_request(issued["code"]))["code"], "no_setup_code")
        issued = self.tree.ex.setup_code({"kind": "vendor", "id": "v-jan"})
        self.tree.clock_offset = contract.SETUP_CODE_TTL_HOURS * 3600 + 1
        self.assertEqual(self.tree.run(self.setup_request(issued["code"]))["code"], "setup_code_expired")

    def test_emergency_account_does_not_block_setup_and_rotates(self):
        first = self.tree.ex.emergency_credentials({"kind": "system", "id": "legatto-recovery-pack"})
        self.assertEqual(first["login"], contract.EMERGENCY_LOGIN)
        issued = self.tree.ex.setup_code({"kind": "vendor", "id": "v-jan"})  # emergency account is not "active"
        self.assertTrue(issued["code"])
        second = self.tree.ex.emergency_credentials({"kind": "system", "id": "legatto-recovery-pack"})
        self.assertNotEqual(first["password"], second["password"])
        self.assertNotEqual(first["totp_secret"], second["totp_secret"])
        user = self.tree.ex.users_doc()["users"][contract.EMERGENCY_LOGIN]
        self.assertEqual(user["kind"], "emergency")
        self.assertFalse(crypto.scrypt_verify(first["password"], user["password"]))
        self.assertTrue(crypto.scrypt_verify(second["password"], user["password"]))
        self.assertNotIn(second["password"], json.dumps(self.tree.audit_entries()))
        res = self.tree.run(self.setup_request(issued["code"], login=contract.EMERGENCY_LOGIN))
        self.assertEqual(res["code"], "reserved_login")

    def test_cli(self):
        env = dict(os.environ, LEGATTO_CONSOLE_PREFIX=self.tree.root)
        cli = os.path.join(harness.CONSOLE_SRC, "bin", "legatto-console-exec")
        proc = subprocess.run([cli, "setup-code", "--json", "--actor", '{"kind":"vendor","id":"v-jan"}'],
                              capture_output=True, text=True, env=env, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertRegex(json.loads(proc.stdout)["code"], r"^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$")
        proc = subprocess.run([cli, "emergency-credentials"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(proc.returncode, executor.EXIT_ARGS)
        self.assertEqual(proc.stdout, "")
        proc = subprocess.run([cli, "process"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = subprocess.run([cli, "bogus"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(proc.returncode, executor.EXIT_ARGS)
        proc = subprocess.run(["setpriv", "--reuid", contract.CONSOLE_USER, "--regid", contract.CONSOLE_GROUP,
                               "--init-groups", cli, "prune"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(proc.returncode, executor.EXIT_PRECOND)

    def test_emergency_credentials_under_the_lock_of_its_ancestor(self):
        # recovery.generate: `process` holds the lock, legatto-recovery-pack calls back.
        env = dict(os.environ, LEGATTO_CONSOLE_PREFIX=self.tree.root)
        cli = os.path.join(harness.CONSOLE_SRC, "bin", "legatto-console-exec")
        args = [cli, "emergency-credentials", "--json"]
        with executor.FileLock(self.tree.ex.p(contract.EXEC_LOCK)):
            nested = subprocess.run(args, capture_output=True, text=True, check=False,
                                    env=dict(env, **{executor.LOCK_HOLDER_ENV: str(os.getpid())}))
            self.assertEqual(nested.returncode, 0, nested.stderr)
            self.assertEqual(json.loads(nested.stdout)["login"], contract.EMERGENCY_LOGIN)
            # Naming a process that is not an ancestor does not bypass the lock.
            stranger = subprocess.run(args, capture_output=True, text=True, check=False,
                                      env=dict(env, **{executor.LOCK_HOLDER_ENV: "1"}))
            self.assertEqual(stranger.returncode, executor.EXIT_LOCK)


if __name__ == "__main__":
    unittest.main()
