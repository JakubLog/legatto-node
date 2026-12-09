"""Validation of every request type (CONTRACT §4.3), envelope, actor and auth."""

import unittest

import harness  # noqa: F401
from legatto_console import contract, crypto, validate
from legatto_console.validate import Invalid

SHA = "4b1e" + "0" * 60
GOOD_HASH = crypto.scrypt_hash("long enough password")
PERSON = {"name": "Anna Nowak", "email": "anna@example.pl", "phone": "+48 600 100 200"}
UUID = "6b1f0000-0000-4000-8000-000000000001"
AUTH_ID = "hskey-authreq-" + "AbCd_-12" * 3
ADD = {"login": "anna.nowak", "full_name": "Anna Nowak", "email": "anna@example.pl", "role": "pracownik",
       "panel": False, "device": "android", "device_label": "", "key_ttl": "30m", "send_email": False}

VALID = {
    "breakglass.enable": [{"hours": 1, "reason": "Aktualizacja systemu"}, {"hours": 8, "reason": "x" * 500}],
    "breakglass.disable": [{}, {"reason": ""}, {"reason": "Koniec prac"}],
    "update.approve": [{"release": "1.5.0", "manifest_sha256": SHA},
                       {"release": "1.5.0-rc.1", "manifest_sha256": SHA, "not_before": "2026-11-22T22:00:00Z"},
                       {"release": "1.5.0", "manifest_sha256": SHA, "install_now": True},
                       {"release": "1.5.0", "manifest_sha256": SHA, "install_now": False,
                        "not_before": "2026-11-22T22:00:00Z"}],
    "update.reject": [{"release": "1.5.0", "manifest_sha256": SHA}, {"release": "2.0.0", "manifest_sha256": SHA,
                                                                     "reason": "Nie teraz"}],
    "update.rollback": [{}, {"to": "1.4.2"}],
    "update.autosecurity": [{"enabled": True}, {"enabled": False}],
    "device.revoke": [{"node_id": "12"}],
    "features.set": [{"feature": "ai", "enabled": True, "ai_providers": ["anthropic"]},
                     {"feature": "ai", "enabled": False}, {"feature": "hibp", "enabled": False},
                     {"feature": "newsletter", "enabled": True, "newsletter_providers": ["getresponse", "resend"]},
                     {"feature": "newsletter", "enabled": False, "newsletter_providers": []},
                     {"feature": "ics", "enabled": True, "ics_hosts": ["kalendarz.example.pl"]},
                     {"feature": "ics", "enabled": False}],
    "recovery.generate": [{}],
    "console.user.reset_totp": [{"login": "anna.nowak"}],
    "console.user.password": [{"login": "anna.nowak", "scrypt": GOOD_HASH}],
    "console.login": [{}],
    "contacts.set": [{"primary": PERSON}, {"primary": PERSON, "secondary": None, "iod": PERSON, "notes": "IOD w 2027"},
                     {"primary": {"name": "Jan", "email": "", "phone": "600100200"}}],
    "console.setup": [{"login": "szef", "display_name": "Szef Biura", "scrypt": GOOD_HASH}],
    "console.onboarding": [{}],
    "recovery.confirm": [{"sha256": SHA}],
    "lockdown.enable": [{"reason": "Podejrzenie ataku"}, {"reason": "x" * 500}],
    "lockdown.disable": [{}, {"reason": ""}, {"reason": "Zagrożenie minęło"}],
    "lockdown.blackbox": [{"office": "kowalski", "reason": "Atak w toku na serwer"}],
    "export.start": [{}],
    "person.add": [ADD, {**ADD, "role": "administrator", "panel": True, "device": "iphone", "key_ttl": "24h"},
                   {**ADD, "role": "posel", "panel": False, "device": "none", "device_label": "telefon służbowy",
                    "send_email": True},
                   {**ADD, "email": "-x@sejm.gov.pl", "full_name": "-" + "x" * 199}],
    "person.import": [{"login": "anna.nowak", "full_name": "Anna Nowak", "crm_id": ""},
                      {"login": "anna.nowak", "full_name": "Anna Nowak", "crm_id": UUID}],
    "person.crm_create": [{"login": "anna.nowak", "email": "anna@example.pl", "send_email": False}],
    "person.crm_link": [{"login": "anna.nowak", "send_email": True}],
    "person.crm_reset_mfa": [{"login": "jan.kowalski", "send_email": False}],
    "person.role.set": [{"login": "anna.nowak", "role": "asystent"}, {"login": "anna.nowak", "role": "administrator"}],
    "person.device.key": [{"login": "anna.nowak", "device": "android", "device_label": "", "key_ttl": "30m"},
                          {"login": "anna.nowak", "device": "computer", "device_label": "Laptop", "key_ttl": "24h"}],
    "person.device.approve": [{"login": "anna.nowak", "auth_id": AUTH_ID, "device": "iphone", "device_label": ""}],
    "person.device.assign": [{"login": "anna.nowak", "node_id": "7"}],
    "person.revoke": [{"login": "anna.nowak", "mode": "all"}, {"login": "anna.nowak", "mode": "pause"},
                      {"login": "anna.nowak", "mode": "devices", "node_ids": ["3", "12"]}],
    "person.resume": [{"login": "anna.nowak"}],
}

INVALID = {
    "breakglass.enable": [{}, {"hours": 0, "reason": "Aktualizacja systemu"}, {"hours": 9, "reason": "Aktualizacja"},
                          {"hours": True, "reason": "Aktualizacja systemu"}, {"hours": "2", "reason": "Aktualizacja"},
                          {"hours": 2, "reason": "za krótki"}, {"hours": 2, "reason": "x" * 501},
                          {"hours": 2, "reason": "linia\nlinia druga"}, {"hours": 2, "reason": "bidi \u202e text ok"},
                          {"hours": 2, "reason": "Aktualizacja systemu", "extra": 1}],
    "breakglass.disable": [{"reason": "x" * 501}, {"reason": 5}],
    "update.approve": [{"release": "1.5", "manifest_sha256": SHA}, {"release": "1.5.0", "manifest_sha256": SHA.upper()},
                       {"release": "1.5.0", "manifest_sha256": SHA, "not_before": "2026-11-22 22:00"},
                       {"release": "1.5.0", "manifest_sha256": SHA, "not_before": "2026-13-40T22:00:00Z"},
                       {"release": "01.5.0", "manifest_sha256": SHA}, {"release": "1.5.0"},
                       {"release": "1.5.0", "manifest_sha256": SHA, "install_now": "true"},
                       {"release": "1.5.0", "manifest_sha256": SHA, "install_now": 1},
                       {"release": "1.5.0", "manifest_sha256": SHA, "install_now": True,
                        "not_before": "2026-11-22T22:00:00Z"}],
    "update.reject": [{"release": "1.5.0", "manifest_sha256": "abc"}, {"release": "1.5.0", "manifest_sha256": SHA,
                                                                        "reason": "x" * 501}],
    "update.rollback": [{"to": "latest"}, {"to": ""}, {"version": "1.0.0"}],
    "update.autosecurity": [{"enabled": "true"}, {"enabled": 1}, {}],
    "device.revoke": [{"node_id": 12}, {"node_id": "0"}, {"node_id": "1; rm"}, {}],
    "features.set": [{"feature": "tracking", "enabled": True}, {"feature": "ai", "enabled": "yes"},
                     {"feature": "getresponse", "enabled": True},
                     {"feature": "ai", "enabled": True}, {"feature": "ai", "enabled": True, "ai_providers": []},
                     {"feature": "ai", "enabled": True, "ai_providers": ["openai"]},
                     {"feature": "ai", "enabled": True, "ai_providers": ["getresponse"]},
                     {"feature": "ai", "enabled": True, "ai_providers": "anthropic"},
                     {"feature": "ai", "enabled": True, "ai_providers": ["mistral", "mistral"]},
                     {"feature": "ai", "enabled": True, "newsletter_providers": ["resend"]},
                     {"feature": "push", "enabled": True, "push_providers": ["fcm"]},
                     {"feature": "ai", "enabled": True, "ics_hosts": []},
                     {"feature": "ics", "enabled": True, "ics_hosts": []},
                     {"feature": "ics", "enabled": True, "ics_hosts": ["192.168.1.10"]},
                     {"feature": "ics", "enabled": True, "ics_hosts": ["cal.example.pl:8443"]},
                     {"feature": "ics", "enabled": True, "ics_hosts": ["https://cal.example.pl"]},
                     {"feature": "ics", "enabled": True, "ics_hosts": ["*.example.pl"]},
                     {"feature": "ics", "enabled": True, "ics_hosts": ["a.example.pl", "a.example.pl"]}],
    "recovery.generate": [{"x": 1}],
    "console.user.reset_totp": [{"login": contract.EMERGENCY_LOGIN}, {"login": "../etc"}],
    "console.user.password": [{"login": "anna", "scrypt": crypto.scrypt_hash("x", n=2 ** 14)},
                              {"login": "anna", "scrypt": "plaintext"},
                              {"login": contract.EMERGENCY_LOGIN, "scrypt": GOOD_HASH}],
    "console.login": [{"password_ok": True}],
    "contacts.set": [{}, {"primary": {"name": "Jan", "email": "", "phone": ""}},
                     {"primary": {"name": "Jan", "email": "nie-email", "phone": ""}},
                     {"primary": {"name": "x" * 201, "email": "a@b.pl", "phone": ""}},
                     {"primary": PERSON, "notes": "x" * 201}, {"primary": {**PERSON, "pesel": "1"}}],
    "console.setup": [{"login": contract.EMERGENCY_LOGIN, "display_name": "Awaria", "scrypt": GOOD_HASH},
                      {"login": "szef", "display_name": "Szef", "scrypt": crypto.scrypt_hash("x", r=1)}],
    "console.onboarding": [{"done": True}],
    "recovery.confirm": [{}, {"sha256": "abc"}, {"sha256": SHA.upper()}],
    "lockdown.enable": [{}, {"reason": "krótko"}, {"reason": "x" * 501}, {"reason": "linia\nlinia druga!"}],
    "lockdown.disable": [{"reason": "x" * 501}, {"reason": 1}],
    "lockdown.blackbox": [{"office": "kowalski"}, {"office": "Kowalski", "reason": "Atak w toku na serwer"},
                          {"office": "../etc", "reason": "Atak w toku na serwer"},
                          {"office": "kowalski", "reason": "krótko"}],
    "export.start": [{"id": "01JDQ4Z6M3X8Y2K7T5R9W0A1BC"}],
    "person.add": [{**ADD, "role": "szef"}, {**ADD, "role": "administrator"}, {**ADD, "role": "pracownik", "panel": True},
                   {**ADD, "login": contract.EMERGENCY_LOGIN}, {**ADD, "login": "v-jan"}, {**ADD, "login": "Anna"},
                   {**ADD, "email": "Anna@example.pl"}, {**ADD, "email": "anna@localhost"}, {**ADD, "full_name": "A"},
                   {**ADD, "full_name": "Anna\nNowak"}, {**ADD, "device": "nokia"}, {**ADD, "key_ttl": "7d"},
                   {**ADD, "device_label": "x" * 41}, {**ADD, "send_email": "1"}, {**ADD, "extra": 1},
                   {k: v for k, v in ADD.items() if k != "panel"}],
    "person.import": [{"login": "anna", "full_name": "Anna Nowak"}, {"login": "anna", "full_name": "Anna", "crm_id": "1"},
                      {"login": "awaryjny", "full_name": "Anna", "crm_id": ""}],
    "person.crm_create": [{"login": "anna", "email": "ANNA@example.pl", "send_email": False},
                          {"login": "anna", "email": "anna@example.pl"}],
    "person.crm_link": [{"login": "anna"}, {"login": "anna", "send_email": "yes"}],
    "person.crm_reset_mfa": [{"login": "anna"}, {"login": "awaryjny", "send_email": False}],
    "person.role.set": [{"login": "anna", "role": "posel"}, {"login": "anna", "role": "szef"}, {"login": "anna"}],
    "person.device.key": [{"login": "anna", "device": "iphone", "device_label": "", "key_ttl": "30m"},
                          {"login": "anna", "device": "android", "device_label": "", "key_ttl": "1h"}],
    "person.device.approve": [{"login": "anna", "auth_id": "hskey-authreq-short", "device": "iphone", "device_label": ""},
                              {"login": "anna", "auth_id": AUTH_ID.upper() + "x", "device": "iphone",
                               "device_label": ""},
                              {"login": "anna", "auth_id": "nodekey:" + "a" * 24, "device": "iphone", "device_label": ""},
                              {"login": "anna", "auth_id": AUTH_ID, "device": "tablet", "device_label": ""}],
    "person.device.assign": [{"login": "anna", "node_id": "0"}, {"login": "anna"}],
    "person.revoke": [{"login": "anna", "mode": "delete"}, {"login": "anna", "mode": "devices"},
                      {"login": "anna", "mode": "devices", "node_ids": []},
                      {"login": "anna", "mode": "devices", "node_ids": ["x"]},
                      {"login": "anna", "mode": "all", "node_ids": ["3"]}],
    "person.resume": [{}, {"login": "v-jan"}],
}


class RequestTypes(unittest.TestCase):
    def test_every_contract_type_is_covered(self):
        self.assertEqual(set(VALID), set(contract.REQUEST_TYPES))
        self.assertEqual(set(INVALID), set(contract.REQUEST_TYPES))

    def test_valid_params(self):
        for rtype, cases in VALID.items():
            for params in cases:
                with self.subTest(type=rtype, params=str(params)[:80]):
                    validate.params_for(rtype, params)

    def test_invalid_params(self):
        for rtype, cases in INVALID.items():
            for params in cases:
                with self.subTest(type=rtype, params=str(params)[:80]):
                    with self.assertRaises(Invalid):
                        validate.params_for(rtype, params)

    def test_unknown_type_and_non_object(self):
        with self.assertRaises(Invalid):
            validate.params_for("system.shell", {})
        with self.assertRaises(Invalid):
            validate.params_for("recovery.generate", [])

    def test_normalisation(self):
        self.assertEqual(validate.params_for("person.revoke", {"login": "anna", "mode": "devices",
                                                               "node_ids": ["12", "3", "3"]})["node_ids"], ["3", "12"])
        self.assertEqual(validate.params_for("breakglass.disable", {}), {"reason": ""})
        approve = {"release": "1.5.0", "manifest_sha256": SHA}
        self.assertEqual(validate.params_for("features.set", {"feature": "ai", "enabled": True,
                                                              "ai_providers": ["mistral", "anthropic"]}),
                         {"feature": "ai", "enabled": True, "ai_providers": ["anthropic", "mistral"]})
        self.assertEqual(validate.params_for("features.set", {"feature": "ai", "enabled": False}),
                         {"feature": "ai", "enabled": False})
        self.assertEqual(validate.params_for("update.approve", {**approve, "install_now": True}),
                         {**approve, "install_now": True})
        self.assertEqual(validate.params_for("update.approve", {**approve, "install_now": False}), approve)


class PeopleHelpers(unittest.TestCase):
    def test_login_from_name(self):
        self.assertEqual(validate.login_from_name("Katarzyna Mazur-Żółć"), "katarzyna.mazur-zolc")
        self.assertEqual(validate.login_from_name("  Łukasz   Wójcik "), "lukasz.wojcik")
        self.assertEqual(validate.login_from_name("Ü"), "")
        self.assertTrue(validate.LOGIN_RE.fullmatch(validate.login_from_name("Jan " + "x" * 80)))

    def test_auth_id_from_text(self):
        for text in (AUTH_ID, f"  {AUTH_ID}\n", f"https://vpn.example.pl/register/{AUTH_ID}", AUTH_ID[-24:],
                     f"headscale auth register --auth-id {AUTH_ID} --user USERNAME"):
            with self.subTest(text=text):
                self.assertEqual(validate.auth_id_from_text(text), AUTH_ID)
        for text in ("", "1234", "hskey-authreq-" + "a" * 23, AUTH_ID + "x"):
            with self.subTest(text=text), self.assertRaises(Invalid):
                validate.auth_id_from_text(text)


class Envelope(unittest.TestCase):
    def test_strict_json(self):
        self.assertEqual(validate.strict_json(b'{"a":1}'), {"a": 1})
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}', b"\xff\xfe", b"{", b""):
            with self.assertRaises(Invalid):
                validate.strict_json(raw)

    def test_envelope_keys_and_version(self):
        base = {"v": 1, "id": "x", "type": "t", "ts": "t", "actor": {}, "auth": {}, "params": {}}
        validate.envelope(dict(base))
        for broken in ({**base, "v": 2}, {**base, "v": True}, {k: v for k, v in base.items() if k != "auth"},
                       {**base, "extra": 1}, []):
            with self.assertRaises(Invalid):
                validate.envelope(broken)

    def test_actor_must_be_in_the_tailnet(self):
        self.assertEqual(validate.actor({"user": "szef", "ip": "100.64.0.9"})["ip"], "100.64.0.9")
        self.assertEqual(validate.actor({"user": "szef", "ip": "FD7A:115C:A1E0:0:0:0:0:5"})["ip"], "fd7a:115c:a1e0::5")
        for actor in ({"user": "szef", "ip": "192.168.1.5"}, {"user": "szef", "ip": "127.0.0.1"},
                      {"user": "szef", "ip": "fd7a:115c:a1e1::5"}, {"user": "Szef", "ip": "100.64.0.9"},
                      {"user": "szef"}, {"user": "szef", "ip": "100.64.0.9", "node": "x"}):
            with self.assertRaises(Invalid):
                validate.actor(actor)

    def test_auth(self):
        self.assertEqual(validate.auth({"method": "local-totp", "totp": "012345"}, "breakglass.disable")["totp"], "012345")
        for auth in ({"method": "local-totp", "totp": "12345"}, {"method": "local-totp", "totp": 123456},
                     {"method": "password", "totp": "123456"}, {"method": "local-totp"}, None,
                     {"method": "setup-code", "code": "AAAA-BBBB-CCCC-DDDD"}):
            with self.assertRaises(Invalid):
                validate.auth(auth, "breakglass.disable")
        validate.auth({"method": "setup-code", "code": "AAAA-BBBB-CCCC-DDDD"}, "console.setup")
        for auth in ({"method": "local-totp", "totp": "123456"}, {"method": "setup-code", "code": "aaaa-bbbb"}):
            with self.assertRaises(Invalid):
                validate.auth(auth, "console.setup")

    def test_local_display(self):
        self.assertEqual(validate.local_display("2026-07-01T10:00:00Z", "Europe/Warsaw"), "01.07.2026 12:00")
        self.assertEqual(validate.local_display("2026-12-01T10:00:00Z", "Europe/Warsaw"), "01.12.2026 11:00")
        self.assertEqual(validate.local_display(None), "—")


if __name__ == "__main__":
    unittest.main()
