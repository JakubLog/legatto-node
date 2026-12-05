"""legatto-tailnet with a fake headscale: enroll, revoke, staff-set, vendors, nodes."""

from __future__ import annotations

import json
import os
import unittest

from harness import DEFAULT_NODES, ToolTestCase, node

OFFICE = json.dumps({"kind": "office-admin", "id": "szef-biura"})
ANSIBLE = json.dumps({"kind": "vendor", "id": "v-jan"})


class TailnetTest(ToolTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.assert_ok(self.run_tool("legatto-policy", "apply", "--timeout", "5"))

    def staff_file(self, staff: list) -> str:
        path = os.path.join(self.tmp, "staff-request.json")
        with open(path, "w") as fh:
            json.dump({"v": 1, "staff": staff}, fh)
        return path

    def test_enroll_staff(self) -> None:
        proc = self.run_tool("legatto-tailnet", "enroll", "--kind", "staff", "--login", "anna", "--actor", OFFICE,
                             "--json")
        self.assert_ok(proc)
        out = json.loads(proc.stdout)
        self.assertEqual((out["kind"], out["user"], out["tags"]), ("staff", "anna", []))
        self.assertTrue(out["key"].startswith("fakekey"))
        self.assertEqual(out["login_server"], "https://vpn.example.test")
        self.assertRegex(out["expires_at"], r"Z$")
        create = [c for c in self.calls("headscale") if c["argv"][:2] == ["preauthkeys", "create"]][0]["argv"]
        self.assertIn("30m", create)
        self.assertEqual(create[create.index("--user") + 1], "1")
        entry = self.audit_entries()[-1]
        self.assertEqual(entry["event"], "device.enroll")
        self.assertNotIn(out["key"], json.dumps(entry))

    def test_enroll_unknown_staff_exit_24(self) -> None:
        proc = self.run_tool("legatto-tailnet", "enroll", "--kind", "staff", "--login", "ewa", "--actor", OFFICE)
        self.assertEqual(proc.returncode, 24)

    def test_enroll_office_device(self) -> None:
        proc = self.run_tool("legatto-tailnet", "enroll", "--kind", "office-device", "--actor", OFFICE, "--json")
        self.assert_ok(proc)
        out = json.loads(proc.stdout)
        self.assertEqual((out["user"], out["tags"]), (None, ["tag:office-device"]))
        create = [c for c in self.calls("headscale") if c["argv"][:2] == ["preauthkeys", "create"]][0]["argv"]
        self.assertIn("tag:office-device", create)

    def test_revoke(self) -> None:
        self.assertEqual(self.run_tool("legatto-tailnet", "revoke", "--node-id", "1", "--actor", OFFICE).returncode,
                         2)
        self.assertEqual(self.run_tool("legatto-tailnet", "revoke", "--node-id", "77", "--actor", OFFICE).returncode,
                         24)
        proc = self.run_tool("legatto-tailnet", "revoke", "--node-id", "2", "--actor", OFFICE, "--json")
        self.assert_ok(proc)
        self.assertEqual(json.loads(proc.stdout)["node_id"], "2")
        self.assertNotIn(2, [n["id"] for n in self.fake()["nodes"]])
        self.assertIn(["-D", "-s", "100.64.0.2"], self.fake()["conntrack"])
        self.assertEqual(self.events()[-1], "device.revoke")

    def test_staff_set_adds_and_removes(self) -> None:
        proc = self.run_tool("legatto-tailnet", "staff-set", "--file", self.staff_file(["ewa", "jan.kowalski"]),
                             "--actor", OFFICE, "--json")
        self.assert_ok(proc)
        out = json.loads(proc.stdout)
        self.assertEqual((out["added"], out["removed"], out["nodes_deleted"]),
                         (["ewa", "jan.kowalski"], ["anna"], ["2"]))
        users = [u["name"] for u in self.fake()["users"]]
        self.assertEqual(sorted(users), ["ewa", "jan.kowalski", "v-jan"])
        self.assertEqual(self.read("var/lib/legatto/tailnet/staff.json")["staff"], ["ewa", "jan.kowalski"])
        installed = self.text("etc/headscale/policy.hujson")
        self.assertIn('"group:staff": ["ewa@", "jan.kowalski@"]', installed)
        self.assertIn("device.staff_set", self.events())

    def test_staff_set_rejects_bad_input(self) -> None:
        for staff in (["Anna"], ["v-jan"], ["ok", 3]):
            with self.subTest(staff=staff):
                proc = self.run_tool("legatto-tailnet", "staff-set", "--file", self.staff_file(staff),
                                     "--actor", OFFICE)
                self.assertEqual(proc.returncode, 2)
        proc = self.run_tool("legatto-tailnet", "staff-set", "--file", self.staff_file(["ewa"]))
        self.assertEqual(proc.returncode, 2)  # --actor is mandatory

    def test_vendors_set_and_key(self) -> None:
        path = os.path.join(self.tmp, "vendors.json")
        with open(path, "w") as fh:
            json.dump({"v": 1, "vendors": ["v-ola"]}, fh)
        proc = self.run_tool("legatto-tailnet", "vendors-set", "--file", path, "--actor", ANSIBLE, "--json")
        self.assert_ok(proc)
        out = json.loads(proc.stdout)
        self.assertEqual((out["created"], out["removed"], out["nodes_deleted"]), (["v-ola"], ["v-jan"], ["4"]))
        key = self.run_tool("legatto-tailnet", "vendor-key", "--login", "v-ola", "--actor", ANSIBLE, "--json")
        self.assert_ok(key)
        self.assertEqual(json.loads(key.stdout)["kind"], "vendor")
        self.assertEqual(self.run_tool("legatto-tailnet", "vendor-key", "--login", "v-jan", "--actor", ANSIBLE)
                         .returncode, 24)

    def test_nodes_format(self) -> None:
        proc = self.run_tool("legatto-tailnet", "nodes", "--json")
        self.assert_ok(proc)
        nodes = json.loads(proc.stdout)["nodes"]
        self.assertEqual([n["id"] for n in nodes], ["1", "2", "3", "4"])
        self.assertEqual(set(nodes[0]), {"id", "name", "user", "tags", "ip4", "ip6", "online", "last_seen",
                                         "expiry"})
        self.assertEqual((nodes[2]["ip4"], nodes[2]["ip6"]), ("100.64.0.3", "fd7a:115c:a1e0::3"))
        self.assertIsNone(nodes[1]["expiry"])


class ProbeTest(ToolTestCase):
    """probe: TSMP ping of online office devices; two failed runs in a row = alarm."""

    def setUp(self) -> None:
        super().setUp()
        offline = dict(node(6, "tagged-devices", ["100.64.0.6", "fd7a:115c:a1e0::6"], ["tag:office-device"]),
                       online=False)
        self.set_fake({"nodes": DEFAULT_NODES + [
            node(5, "tagged-devices", ["100.64.0.5", "fd7a:115c:a1e0::5"], ["tag:office-device"]), offline]})

    def probe(self) -> dict:
        proc = self.run_tool("legatto-tailnet", "probe", "--json")
        self.assert_ok(proc)
        out = json.loads(proc.stdout)
        status = self.read("var/lib/legatto/status/tailnet.json")
        self.assertEqual({k: status[k] for k in out}, out)
        self.assertEqual(status["ok"], out["alarm"] == [])
        return out

    def pinged(self) -> list:
        return [c["argv"][-1] for c in self.calls("tailscale") if c["argv"][:1] == ["ping"]]

    def test_alarm_after_two_failed_runs_and_recovery(self) -> None:
        # Everyone fails: the staff laptop (2), the vendor (4) and the offline device (6) are never probed.
        self.set_fake({"ping_fail": ["100.64.0.2", "100.64.0.3", "100.64.0.4", "100.64.0.6"]})
        out = self.probe()
        self.assertEqual((out["online"], out["reachable"], out["failing"], out["alarm"]), (2, 1, ["3"], []))
        self.assertEqual(sorted(set(self.pinged())), ["100.64.0.3", "100.64.0.5"])
        self.assertEqual(self.pinged().count("100.64.0.3"), 3)
        self.assertNotIn("device.unreachable", self.events())
        out = self.probe()
        self.assertEqual((out["failing"], out["alarm"]), (["3"], ["3"]))
        entry = self.audit_entries()[-1]
        self.assertEqual((entry["event"], entry["params"]["alarm"], entry["params"]["added"]),
                         ("device.unreachable", ["3"], ["3"]))
        status = self.text("var/lib/legatto/status/tailnet.json")
        for secret in ("100.64.", "fd7a:", "n3", "tagged-devices"):
            self.assertNotIn(secret, status)
        self.probe()
        self.assertEqual(self.events().count("device.unreachable"), 1)  # unchanged alarm: no new entry
        self.set_fake({"ping_fail": []})
        out = self.probe()
        self.assertEqual((out["reachable"], out["failing"], out["alarm"]), (2, [], []))
        entry = self.audit_entries()[-1]
        self.assertEqual((entry["params"]["alarm"], entry["params"]["cleared"]), ([], ["3"]))

    def test_first_ping_lost_while_the_session_starts(self) -> None:
        self.set_fake({"ping_flaky": {"100.64.0.3": 2}})
        for _ in range(2):
            out = self.probe()
            self.assertEqual((out["reachable"], out["failing"]), (2, []))

    def test_device_failing_once_or_going_offline_never_alarms(self) -> None:
        self.set_fake({"ping_fail": ["100.64.0.3"]})
        self.probe()
        self.set_fake({"ping_fail": []})
        self.assertEqual(self.probe()["failing"], [])
        self.set_fake({"ping_fail": ["100.64.0.3"]})
        self.assertEqual(self.probe()["alarm"], [])  # failures must be consecutive
        self.set_fake({"nodes": [dict(n, online=False) if n["id"] == 3 else n for n in self.fake()["nodes"]]})
        out = self.probe()
        self.assertEqual((out["online"], out["failing"], out["alarm"]), (1, [], []))
        self.assertNotIn("device.unreachable", self.events())

    def test_headscale_down_keeps_the_alarm(self) -> None:
        self.set_fake({"ping_fail": ["100.64.0.3"]})
        self.probe()
        self.assertEqual(self.probe()["alarm"], ["3"])
        self.set_fake({"headscale_down": True})
        self.assertEqual(self.run_tool("legatto-tailnet", "probe").returncode, 1)
        status = self.read("var/lib/legatto/status/tailnet.json")
        self.assertEqual((status["ok"], status["online"], status["alarm"]), (False, None, ["3"]))


if __name__ == "__main__":
    unittest.main()
