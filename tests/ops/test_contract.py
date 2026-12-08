"""tests/ops: the ops tools agree with contract.yml (CONTRACT §1 pkt 1)."""

from __future__ import annotations

import hashlib
import os
import re
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, os.path.dirname(__file__))
from contract_util import load_contract, load_tool, service_list_expression  # noqa: E402

REPO = Path(os.environ.get("REPO", Path(__file__).resolve().parents[2]))
SBIN = REPO / "sbin"
TOOLS = {
    "legatto-health": SBIN / "legatto-health",
    "legatto-pgdump": SBIN / "legatto-pgdump",
    "legatto-restore-test": SBIN / "legatto-restore-test",
    "legatto-recovery-pack": SBIN / "legatto-recovery-pack",
    "legatto-export": SBIN / "legatto-export",
    "legatto-lockdown": SBIN / "legatto-lockdown",
    "legatto_age": SBIN / "legatto_age.py",
}
INLINE = re.compile(r'^([A-Z_]+) = "([^"]*)"\s+# contract: ([a-z_]+(?:\.[a-z_0-9]+)?)\s*$')
ANY_REF = re.compile(r"# contract: ([a-z_]+(?:\.[a-z_0-9]+)?)")


def resolve(contract: dict, ref: str):
    node = contract
    for part in ref.split("."):
        if not isinstance(node, dict) or part not in node:
            raise KeyError(ref)
        node = node[part]
    return node


class ContractConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.contract = load_contract(REPO)

    def test_every_reference_exists(self) -> None:
        for name, path in TOOLS.items():
            for ref in ANY_REF.findall(path.read_text(encoding="utf-8")):
                with self.subTest(tool=name, ref=ref):
                    resolve(self.contract, ref)

    def test_inline_constants_match(self) -> None:
        checked = 0
        for name, path in TOOLS.items():
            for line in path.read_text(encoding="utf-8").splitlines():
                m = INLINE.match(line)
                if not m:
                    continue
                const, value, ref = m.groups()
                expected = resolve(self.contract, ref)
                with self.subTest(tool=name, const=const):
                    if ref.startswith("legatto_cli."):
                        self.assertEqual(value, f"/usr/local/sbin/{expected}")
                    elif ref.startswith("legatto_credentials."):
                        self.assertEqual(value, expected)
                    elif ref == "legatto_paths.share":
                        self.assertTrue(value.startswith(expected + "/"), value)
                    else:
                        self.assertEqual(value, expected)
                checked += 1
        self.assertGreater(checked, 25)

    def test_health_lists(self) -> None:
        health = load_tool(TOOLS["legatto-health"])
        self.assertEqual(list(health.COMPOSE_SERVICES), self.contract["legatto_compose_services"])
        self.assertEqual([k for k, _ in health.KUMA_FIELDS], self.contract["legatto_kuma_fields"])
        self.assertEqual(self.contract["legatto_kuma_interval"], f"{health.INTERVAL_SECONDS // 60}min")
        self.assertEqual(dict(health.KUMA_FIELDS)["ctbad"],
                         service_list_expression(self.contract["legatto_compose_services"]))

    def test_checksum_sql_identical(self) -> None:
        pgdump = load_tool(TOOLS["legatto-pgdump"])
        restore = load_tool(TOOLS["legatto-restore-test"])
        self.assertEqual(pgdump.CHECKSUM_SQL, restore.CHECKSUM_SQL)

    def test_audit_events_are_contract_events(self) -> None:
        events = {"backup.pgdump", "backup.restore_test", "backup.recovery_pack", "backup.export"}
        self.assertIn("backup", self.contract["legatto_audit"]["categories"])
        found = set()
        for path in TOOLS.values():
            found |= set(re.findall(r'"(backup\.[a-z_]+)"', path.read_text(encoding="utf-8")))
        self.assertEqual(found, events)

    def test_wordlist_pinned(self) -> None:
        pack = load_tool(TOOLS["legatto-recovery-pack"])
        data = (SBIN / "eff_large_wordlist.txt").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), pack.WORDLIST_SHA256)
        self.assertEqual(load_tool(TOOLS["legatto-export"]).WORDLIST_SHA256, pack.WORDLIST_SHA256)

    def test_export_constants(self) -> None:
        export = load_tool(TOOLS["legatto-export"])
        self.assertEqual(export.TTL_SECONDS, self.contract["legatto_export_ttl_seconds"])
        self.assertEqual(export.STORAGE_VOLUME, self.contract["legatto_compose_project"] + "_storage-data")
        self.assertIn("export", self.contract["legatto_status_files"])
        self.assertIn("export.start", self.contract["legatto_requests"]["types"])
        self.assertEqual(self.contract["legatto_units"]["export_prune"], "legatto-export-prune.timer")

    def test_lockdown_contract(self) -> None:
        lockdown = load_tool(TOOLS["legatto-lockdown"])
        events = {f"lockdown.{e}" for e in ("enable", "disable", "blackbox", "sealed", "seal_failed", "unseal")}
        text = TOOLS["legatto-lockdown"].read_text(encoding="utf-8")
        self.assertEqual(set(re.findall(r'"(lockdown\.[a-z_]+)"', text)) - {"lockdown.json"}, events)
        self.assertIn("lockdown", self.contract["legatto_audit"]["categories"])
        self.assertIn("lockdown", self.contract["legatto_status_files"])
        settings = self.contract["legatto_lockdown"]
        self.assertEqual(list(lockdown.MODES), settings["modes"])
        self.assertEqual((lockdown.REASON_MIN, lockdown.REASON_MAX),
                         (settings["reason_min_chars"], settings["reason_max_chars"]))
        project = self.contract["legatto_compose_project"]
        self.assertEqual(lockdown.VOLUMES, tuple(f"{project}_{v}" for v in ("db-data", "storage-data", "db-config")))
        for kind in ("lockdown.enable", "lockdown.disable", "lockdown.blackbox"):
            self.assertIn(kind, self.contract["legatto_requests"]["types"])

    def test_cli_names(self) -> None:
        cli = self.contract["legatto_cli"]
        for key in ("health", "pgdump", "restore_test", "recovery_pack", "export", "lockdown"):
            with self.subTest(cli=key):
                self.assertTrue((SBIN / cli[key]).is_file())

    def test_age_pin(self) -> None:
        """legatto_age, versions.yml legatto_host_binaries.age and the contract paths agree."""
        age = load_tool(TOOLS["legatto_age"])
        pin = yaml.safe_load((REPO / "contract/versions.yml").read_text(encoding="utf-8"))[
            "legatto_host_binaries"]["age"]
        paths = self.contract["legatto_paths"]
        self.assertEqual((age.AGE, age.AGE_KEYGEN), (paths["age"], paths["age_keygen"]))
        self.assertEqual([os.path.basename(m) for m in pin["members"]],
                         [os.path.basename(paths["age"]), os.path.basename(paths["age_keygen"])])
        self.assertGreaterEqual(tuple(int(x) for x in pin["version"].split(".")), age.MIN_VERSION)
        self.assertIn(f"/v{pin['version']}/age-v{pin['version']}-linux-amd64.tar.gz", pin["url"])
        self.assertRegex(pin["sha256"], r"^[0-9a-f]{64}$")

    def test_tools_run_age_only_through_legatto_age(self) -> None:
        """No tool starts a bare `age` from PATH (Ubuntu's 1.1 has no post-quantum recipients)."""
        for name in ("legatto-lockdown", "legatto-export", "legatto-recovery-pack"):
            text = TOOLS[name].read_text(encoding="utf-8")
            with self.subTest(tool=name):
                self.assertIn("import legatto_age", text)
                self.assertNotRegex(text, r'[\[(]\s*"age(-keygen)?"')
                self.assertNotRegex(text, r"age1\[|AGE-SECRET-KEY-1")  # key formats live in legatto_age only


if __name__ == "__main__":
    unittest.main(verbosity=2)
