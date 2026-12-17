"""The panel as deployed: legatto-console user, unix socket, Caddy headers, executor running as root."""

import http.client
import io
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
import zipfile

import harness
from harness import ADMIN_HOST, OFFICE_IP, STAFF_IP
from legatto_console import contract, crypto, web

PASSWORD = "correct horse battery"


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=60)
        self.socket_path = path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(60)
        sock.connect(self.socket_path)
        self.sock = sock


class Browser:
    def __init__(self, socket_path, ip=OFFICE_IP):
        self.socket_path = socket_path
        self.ip = ip
        self.cookies = {}
        self.raw = b""  # body of the last response as bytes (downloads)

    def request(self, method, path, form=None, headers=None, raw_body=None):
        conn = UnixHTTPConnection(self.socket_path)
        hdrs = {"Host": ADMIN_HOST, "X-Forwarded-Host": ADMIN_HOST, "X-Forwarded-For": self.ip,
                "X-Forwarded-Proto": "https", "X-Legatto-Surface": "admin"}
        if self.cookies:
            hdrs["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        body = raw_body
        if form is not None:
            body = urllib.parse.urlencode(form).encode()
            hdrs["Content-Type"] = "application/x-www-form-urlencoded"
        hdrs.update(headers or {})
        hdrs = {k: v for k, v in hdrs.items() if v is not None}
        conn.request(method, path, body=body, headers=hdrs)
        response = conn.getresponse()
        self.raw = response.read()
        content = self.raw.decode("utf-8", "replace")
        for header in response.headers.get_all("Set-Cookie") or []:
            name, value = header.split(";", 1)[0].split("=", 1)
            if "Max-Age=0" in header:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
        conn.close()
        return response.status, response.headers, content

    @staticmethod
    def csrf(html):
        match = re.search(r'name="csrf" value="([^"]+)"', html)
        return match.group(1) if match else ""


class PanelCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not harness.IS_ROOT:
            raise unittest.SkipTest("needs root (run through tests/console/run.sh)")

    def setUp(self):
        self.tree = harness.ServerTree()
        self.tree.add_user("szef", PASSWORD)
        self.tree.add_user("anna", PASSWORD)
        self.tree.write_json(contract.ONBOARDING_FILE, {"v": 1, "completed_at": "2026-12-01T09:00:00Z"},
                             mode=0o640, gid=self.tree.gid)
        self.sockdir = tempfile.mkdtemp(prefix="legatto-console-sock-")
        os.chown(self.sockdir, self.tree.uid, self.tree.gid)
        self.socket_path = os.path.join(self.sockdir, "office-console.sock")
        env = dict(os.environ, LEGATTO_CONSOLE_PREFIX=self.tree.root)
        self.panel = subprocess.Popen(
            ["setpriv", "--reuid", contract.CONSOLE_USER, "--regid", contract.CONSOLE_GROUP, "--init-groups",
             "python3", "-I", "-B", os.path.join(harness.CONSOLE_SRC, "bin", "legatto-console"), "serve",
             "--listen", self.socket_path], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 15
        while not os.path.exists(self.socket_path):
            if self.panel.poll() is not None or time.monotonic() > deadline:
                self.fail("panel did not start: " + self.panel.stderr.read().decode())
            time.sleep(0.05)
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.executor_loop, daemon=True)
        self.worker.start()

    def executor_loop(self):
        while not self.stop.is_set():
            try:
                self.tree.ex.process(once=True)
            except Exception as exc:  # noqa: BLE001 - surfaced through missing results
                print("executor:", exc)
            time.sleep(0.05)

    def tearDown(self):
        self.stop.set()
        self.worker.join(5)
        self.panel.terminate()
        self.panel.wait(10)
        self.panel.stdout.close()
        self.panel.stderr.close()
        self.tree.cleanup()

    def browser(self, ip=OFFICE_IP):
        return Browser(self.socket_path, ip)

    def login(self, browser, user="szef", password=PASSWORD, totp=None):
        status, _, html = browser.request("GET", "/console/logowanie")
        self.assertEqual(status, 200)
        self.tree.forget_step(user)
        return browser.request("POST", "/console/logowanie", form={
            "csrf": browser.csrf(html), "login": user, "password": password,
            "totp": totp or self.tree.totp(user)})

    def action(self, browser, path, form, user="szef"):
        status, _, html = browser.request("GET", "/console/moje-konto")  # renders even before the first-run guide ends
        self.tree.forget_step(user)
        data = dict(form, csrf=browser.csrf(html), totp=self.tree.totp(user))
        return browser.request("POST", path, form=data)

    def follow(self, browser, location):
        parts = urllib.parse.urlsplit(location)
        return browser.request("GET", parts.path + (f"?{parts.query}" if parts.query else ""))

    def spool_count(self):
        return len(os.listdir(self.tree.p(contract.REQUESTS_ARCHIVE)))


class EntryChecks(PanelCase):
    def test_caddy_headers_host_and_tailnet_only(self):
        b = self.browser()
        self.assertEqual(b.request("GET", "/console/", headers={"Host": "app.legatto-example.example"})[0], 421)
        self.assertEqual(b.request("GET", "/console/", headers={"X-Forwarded-Host": "evil.example"})[0], 421)
        self.assertEqual(b.request("GET", "/console/", headers={"X-Legatto-Surface": None})[0], 403)
        self.assertEqual(b.request("GET", "/console/", headers={"X-Forwarded-For": "203.0.113.9"})[0], 403)
        self.assertEqual(b.request("GET", "/console/", headers={"X-Forwarded-For": None})[0], 403)
        status, headers, _ = b.request("GET", "/console")
        self.assertEqual((status, headers["Location"]), (308, "/console/"))
        status, headers, _ = b.request("GET", "/console/")
        self.assertEqual((status, headers["Location"]), (303, "/console/logowanie"))
        for name in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
                     "Cache-Control"):
            self.assertIn(name, headers)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        # no-referrer makes browsers send `Origin: null` on form POSTs: every action would be refused.
        self.assertEqual(headers["Referrer-Policy"], "same-origin")
        self.assertEqual(b.request("PUT", "/console/")[0], 405)
        self.assertEqual(b.request("POST", "/console/logowanie", raw_body=b"x" * (web.MAX_BODY + 1),
                                   headers={"Content-Type": "application/x-www-form-urlencoded"})[0], 413)
        status, headers, css = b.request("GET", "/console/static/app.css")
        self.assertEqual((status, headers["Content-Type"]), (200, "text/css; charset=utf-8"))
        status, headers, _ = b.request("GET", "/console/static/app.js")
        self.assertEqual((status, headers["Content-Type"]), (200, "text/javascript; charset=utf-8"))
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertEqual(b.request("POST", "/console/static/app.js")[0], 405)


class Login(PanelCase):
    def test_login_cookie_flags_and_session(self):
        b = self.browser()
        status, headers, html = b.request("GET", "/console/logowanie")
        pre = headers["Set-Cookie"]
        self.assertTrue(pre.startswith("__Host-lgc_pre="))
        for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, pre)
        status, headers, _ = self.login(b)
        self.assertEqual((status, headers["Location"]), (303, "/console/"), _)
        session_cookie = [c for c in headers.get_all("Set-Cookie") if c.startswith("__Host-lgc=")][0]
        for flag in ("Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(flag, session_cookie)
        status, _, html = b.request("GET", "/console/")
        self.assertEqual(status, 200)
        self.assertIn("Dzień dobry", html)
        self.assertIn("console.login", json.dumps(self.tree.audit_entries()))

    def test_wrong_password_never_reaches_the_executor_and_is_throttled(self):
        b = self.browser()
        before = self.spool_count()
        status, _, html = self.login(b, password="wrong password!")
        self.assertEqual(status, 401)
        self.assertIn("Nieprawidłowy login, hasło lub kod TOTP", html)
        status, _, _ = self.login(b, user="nieistnieje", totp="123456")
        self.assertEqual(status, 401)
        self.assertEqual(self.spool_count(), before)
        for _ in range(web.LOGIN_FAIL_LIMIT):
            self.login(b, password="wrong password!")
        status, _, html = self.login(b)  # even the right password is refused while throttled
        self.assertEqual(status, 429)

    def test_failed_logins_from_one_address_do_not_lock_the_login_elsewhere(self):
        other = self.browser(STAFF_IP)  # any tailnet client that reaches admin and knows a login name
        for _ in range(web.LOGIN_FAIL_LIMIT):
            self.assertEqual(self.login(other, password="wrong password!")[0], 401)
        status, headers, _ = self.login(self.browser())  # the account owner on the office device
        self.assertEqual((status, headers["Location"]), (303, "/console/"))
        status, _, html = self.login(other)
        self.assertEqual(status, 429)
        self.assertIn("Zbyt wiele nieudanych prób", html)

    def test_wrong_totp_is_rejected_by_the_executor(self):
        b = self.browser()
        status, _, html = b.request("GET", "/console/logowanie")
        good = self.tree.totp("szef")
        bad = "000000" if good != "000000" else "111111"
        status, _, html = b.request("POST", "/console/logowanie", form={
            "csrf": b.csrf(html), "login": "szef", "password": PASSWORD, "totp": bad})
        self.assertEqual(status, 401)
        self.assertNotIn("__Host-lgc", b.cookies)
        self.assertIn("console.login_failed", json.dumps(self.tree.audit_entries()))

    def test_login_csrf_required(self):
        b = self.browser()
        b.request("GET", "/console/logowanie")
        status, _, _ = b.request("POST", "/console/logowanie", form={
            "csrf": "x" * 43, "login": "szef", "password": PASSWORD, "totp": self.tree.totp("szef")})
        self.assertEqual(status, 403)

    def test_session_bound_to_ip_and_logout(self):
        b = self.browser()
        self.login(b)
        moved = Browser(self.socket_path, STAFF_IP)
        moved.cookies = dict(b.cookies)
        self.assertEqual(moved.request("GET", "/console/")[0], 303)
        self.assertEqual(b.request("GET", "/console/")[0], 303)  # the session was dropped, not just refused
        self.login(b)
        _, _, html = b.request("GET", "/console/")
        token = b.cookies["__Host-lgc"]
        self.assertEqual(b.request("POST", "/console/wyloguj", form={"csrf": b.csrf(html)})[0], 303)
        b.cookies["__Host-lgc"] = token
        self.assertEqual(b.request("GET", "/console/")[0], 303)

    def test_idle_logout_ping_and_notice(self):
        b = self.browser()
        self.assertEqual(b.request("GET", "/console/ping")[0], 401)
        self.login(b)
        self.assertEqual(b.request("GET", "/console/ping")[0], 204)
        _, _, html = b.request("GET", "/console/")
        self.assertIn(f'data-idle="{web.IDLE_LOGOUT_SECONDS}"', html)
        status, headers, _ = b.request("POST", "/console/wyloguj", form={"csrf": b.csrf(html), "powod": "bezczynnosc"})
        self.assertEqual((status, headers["Location"]), (303, "/console/logowanie?powod=bezczynnosc"))
        self.assertEqual(b.request("GET", "/console/ping")[0], 401)
        _, _, html = b.request("GET", headers["Location"])
        self.assertIn("Wylogowano automatycznie po 5 minutach", html)
        self.assertGreater(web.SESSION_IDLE_SECONDS, web.IDLE_LOGOUT_SECONDS)  # server never ends a session first


class Actions(PanelCase):
    def test_csrf_and_origin_checks(self):
        b = self.browser()
        self.login(b)
        before = self.spool_count()
        self.tree.forget_step("szef")
        form = {"totp": self.tree.totp("szef")}
        self.assertEqual(b.request("POST", "/console/dostep/zamknij", form=form)[0], 403)
        self.assertEqual(b.request("POST", "/console/dostep/zamknij", form=dict(form, csrf="forged"))[0], 403)
        _, _, html = b.request("GET", "/console/")
        status, _, _ = b.request("POST", "/console/dostep/zamknij", form=dict(form, csrf=b.csrf(html)),
                                 headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)
        status, _, _ = b.request("POST", "/console/dostep/zamknij", form=dict(form, csrf=b.csrf(html)),
                                 headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)
        self.assertEqual(self.spool_count(), before)
        status, headers, _ = self.action(b, "/console/dostep/zamknij", {})
        self.assertEqual(status, 303)
        self.assertRegex(headers["Location"], r"^/console/zadania/[0-9A-Z]{26}$")
        status, _, html = self.follow(b, headers["Location"])
        self.assertEqual(status, 200)
        self.assertIn("Wykonano", html)

    def test_validation_errors_stay_in_the_panel(self):
        b = self.browser()
        self.login(b)
        before = self.spool_count()
        status, headers, _ = self.action(b, "/console/dostep/otworz", {"hours": "2", "reason": "krótko"})
        self.assertEqual((status, headers["Location"]), (303, "/console/dostep"))
        _, _, html = b.request("GET", "/console/dostep")
        self.assertIn("musi mieć od 10 do 500 znaków", html)
        self.assertEqual(self.spool_count(), before)

    def test_breakglass_from_the_panel(self):
        self.tree.fake(contract.CLI_BREAKGLASS, {"enable": {"rc": 0, "stdout": {
            "window_id": "w1", "started_at": "2026-11-21T10:00:00Z", "expires_at": "2026-11-21T12:00:00Z",
            "policy_asserted": True}}})
        b = self.browser()
        self.login(b)
        status, headers, _ = self.action(b, "/console/dostep/otworz", {
            "hours": "3", "reason": "Prośba dostawcy:\r\n aktualizacja   ACL"})
        status, _, html = self.follow(b, headers["Location"])
        self.assertIn("Dostęp serwisowy otwarty", html)
        argv = self.tree.calls(contract.CLI_BREAKGLASS)[-1]["argv"]
        self.assertEqual(argv[:5], ["enable", "--hours", "3", "--reason", "Prośba dostawcy: aktualizacja ACL"])

    def test_result_pages_are_private_and_sensitive_data_expires(self):
        self.tree.fake(contract.CLI_TAILNET, {"enroll": {"rc": 0, "stdout": {
            "kind": "office-device", "user": None, "tags": ["tag:office-device"], "key": "hskey-auth-123",
            "key_id": "4", "expires_at": "2026-11-21T10:30:00Z", "login_server": "https://vpn.legatto-example.example"}}})
        doc = self.tree.ex.people_doc()
        doc["people"]["anna"] = self.tree.ex.new_person("anna", "Anna Nowak", "anna@example.pl", "administrator",
                                                        True, None, "szef")
        self.tree.ex.save_people(doc)
        b = self.browser()
        self.login(b)
        status, headers, _ = self.action(b, "/console/osoby/klucz", {"login": "anna", "device": "computer",
                                                                     "device_label": "", "key_ttl": "30m"})
        location = headers["Location"]
        status, _, html = self.follow(b, location)
        self.assertEqual(status, 200)
        self.assertIn("hskey-auth-123", html)
        self.assertIn("tailscale up --login-server=https://vpn.legatto-example.example", html)
        other = self.browser()
        self.login(other, user="anna")
        status, _, html = self.follow(other, location)
        self.assertEqual(status, 404)
        self.assertNotIn("hskey-auth-123", html)
        self.tree.clock_offset = contract.SENSITIVE_RESULT_TTL_SECONDS + 1
        self.tree.ex.prune()
        self.tree.clock_offset = 0
        status, _, html = self.follow(b, location)
        self.assertNotIn("hskey-auth-123", html)

    def test_must_change_password_flow(self):
        self.tree.add_user("nowy", "haslo startowe 123", must_change=True)
        b = self.browser()
        status, headers, _ = self.login(b, user="nowy", password="haslo startowe 123")
        self.assertEqual(headers["Location"], "/console/moje-konto")
        self.assertEqual(b.request("GET", "/console/aktualizacje")[0], 303)
        status, _, html = b.request("GET", "/console/moje-konto")
        self.assertNotIn("Nowy kod do aplikacji", html)  # only the password while it must change
        self.tree.forget_step("nowy")
        status, headers, _ = b.request("POST", "/console/moje-konto/haslo", form={
            "csrf": b.csrf(html), "totp": self.tree.totp("nowy"), "current": "haslo startowe 123",
            "new": "moje nowe haslo 2026", "new2": "moje nowe haslo 2026"})
        status, _, html = self.follow(b, headers["Location"])
        self.assertIn("Hasło zmienione", html)
        self.assertEqual(b.request("GET", "/console/aktualizacje")[0], 200)
        self.assertFalse(self.tree.ex.users_doc()["users"]["nowy"]["must_change"])

    def test_temporary_password_shown_once_to_the_admin(self):
        b = self.browser()
        self.login(b)
        status, headers, _ = self.action(b, "/console/osoby/haslo-startowe", {"login": "anna"})
        status, _, html = self.follow(b, headers["Location"])
        password = re.search(r'<p class="secret">([a-z2-9-]{29})</p>', html).group(1)
        stored = self.tree.ex.users_doc()["users"]["anna"]
        self.assertTrue(crypto.scrypt_verify(password, stored["password"]))
        self.assertTrue(stored["must_change"])

    def test_paused_account_loses_its_session(self):
        doc = self.tree.ex.people_doc()
        doc["people"]["anna"] = self.tree.ex.new_person("anna", "Anna Nowak", None, "administrator", True, None,
                                                        "szef")
        self.tree.ex.save_people(doc)
        self.tree.fake(contract.CLI_TAILNET, {"nodes": {"rc": 0, "stdout": {"nodes": []}}})
        a = self.browser()
        self.login(a)
        anna = self.browser(STAFF_IP)
        self.login(anna, user="anna")
        self.assertEqual(anna.request("GET", "/console/")[0], 200)
        status, headers, _ = self.action(a, "/console/osoby/odbierz", {"login": "anna", "mode": "pause"})
        _, _, html = self.follow(a, headers["Location"])
        self.assertIn("Logowanie do panelu zablokowane", html)
        self.assertEqual(anna.request("GET", "/console/")[0], 303)


class Pages(PanelCase):
    def write_status(self):
        t = self.tree
        sha = "c" * 64
        t.write_json(contract.STATUS_DIR + "/update.json", {
            "v": 1, "component": "update", "ts": "2026-11-21T10:00:00Z", "ok": True,
            "installed": {"version": "1.4.0", "sequence": 7, "manifest_sha256": "d" * 64,
                          "installed_at": "2026-11-20T01:00:00Z"},
            "channel": "stable", "sig": "ok", "upd": "pending", "auto_security": {"policy": True, "admin_optout": False},
            "last_check": {"ts": "2026-11-21T09:00:00Z", "ok": True, "index_sequence": 9,
                           "index_expires": "2026-12-20T00:00:00Z"},
            "pending": [{"version": "1.5.0", "sequence": 8, "type": "feature", "manifest_sha256": sha,
                         "state": "waiting-approval", "earliest_install_at": "2026-11-22T01:00:00Z",
                         "egress_widening": True, "changelog_url": "https://updates.legatto.pl/v1/notes/1.5.0"}]},
            mode=0o644)
        t.write_json(contract.UPDATE_PENDING + "/1.5.0.json", {
            "v": 1, "version": "1.5.0", "notes_md": "## Zmiany\n<script>alert(1)</script>",
            "signers": {"manifest": ["release-a@legatto.pl"]}, "verify": {"ok": True, "code": "ok", "detail": ""},
            "egress": {"widening": True, "added": [{"role": "app", "host": "api.example.com", "port": 443}],
                       "removed": []}, "advisories": [], "approval": None, "rejection": None}, mode=0o644)
        t.write_json(contract.STATUS_DIR + "/breakglass.json", {
            "v": 1, "component": "breakglass", "ts": "2026-11-21T10:00:00Z", "ok": True, "active": False})
        t.write_json(contract.STATUS_DIR + "/egress.json", {
            "v": 1, "component": "egress", "ts": "2026-11-21T10:00:00Z", "ok": True, "mode": "observe",
            "denied_5m": 3, "last_apply_at": "2026-11-21T09:00:00Z"})
        t.write_json(contract.BREAKGLASS_SUMMARIES + "/w1.json", {
            "v": 1, "window_id": "w1", "actor": {"kind": "office-admin", "id": "szef"}, "reason": "Aktualizacja",
            "started_at": "2026-11-20T10:00:00Z", "expires_at": "2026-11-20T12:00:00Z",
            "closed_at": "2026-11-20T11:00:00Z", "close_reason": "disabled",
            "ssh": {"logins": [{"ts": "2026-11-20T10:05:00Z", "user": "v-jan", "ip": "100.64.0.9",
                                "node": "v-jan-mac", "key_fp": "SHA256:abc"}], "logouts": 1, "fails": 0},
            "sudo": {"count": 1, "commands": [{"ts": "2026-11-20T10:06:00Z", "user": "v-jan",
                                               "command": "/usr/bin/systemctl status"}], "truncated": False},
            "admin_http": {"requests": 0, "paths": {}}, "ansible": [],
            "audit": {"from_seq": 10, "to_seq": 20, "head": "e" * 64, "chain_ok": True}}, mode=0o644)
        t.write_json(contract.BREAKGLASS_SUMMARIES + "/w2.json", {
            "v": 1, "window_id": "w2", "actor": {"kind": "bootstrap", "id": "v-jan"},
            "reason": "bootstrap: pierwsza instalacja", "started_at": "2026-11-19T10:00:00Z",
            "expires_at": "2026-11-19T20:00:00Z", "closed_at": "2026-11-19T18:00:00Z", "close_reason": "disabled",
            "extended": {"at": "2026-11-19T15:00:00Z", "actor": {"kind": "vendor", "id": "v-jan"}, "hours": 4,
                         "reason": "onboarding: phase B needs more time",
                         "expires_at_before": "2026-11-19T16:00:00Z", "seq": 7},
            "ssh": {"logins": [], "logouts": 0, "fails": 0}, "sudo": {"count": 0, "commands": [], "truncated": False},
            "admin_http": {"requests": 0, "paths": {}}, "ansible": [],
            "audit": {"from_seq": 1, "to_seq": 9, "head": "f" * 64, "chain_ok": True}}, mode=0o644)
        t.fake(contract.CLI_TAILNET, {"nodes": {"rc": 0, "stdout": {"nodes": [
            {"id": "1", "name": "srv", "user": "server", "tags": ["tag:server"], "ip4": "100.64.0.1",
             "ip6": "fd7a:115c:a1e0::1", "online": True, "last_seen": None, "expiry": None},
            {"id": "5", "name": "biuro-laptop", "user": "biuro", "tags": ["tag:office-device"], "ip4": "100.64.0.5",
             "ip6": "fd7a:115c:a1e0::5", "online": True, "last_seen": "2026-11-21T10:00:00Z", "expiry": None}]}}})
        t.write_json(contract.STAFF_FILE, {"v": 1, "staff": ["anna.nowak"]})
        t.ex.refresh_snapshot()

    def test_every_page_renders(self):
        self.write_status()
        b = self.browser()
        self.login(b)
        expectations = {
            "/console/": ["Dzień dobry", "Do zrobienia", "Zapisz pakiet odzyskiwania", "Nowa wersja systemu czeka",
                          "Szczegóły techniczne serwera", "1.4.0", "podpis poprawny",
                          "Pakiet odzyskiwania nie jest zapisany"],
            "/console/aktualizacje": ["Wydanie 1.5.0", "api.example.com", "Zatwierdź wydanie", "&lt;script&gt;",
                                      "Wyłącz automatyczne poprawki", "Zatwierdź i zainstaluj teraz",
                                      "Nie omija obowiązkowego opóźnienia kanału"],
            "/console/dostep": ["Otwórz dostęp serwisowy", "Aktualizacja"],
            "/console/dostep/okno/w1": ["v-jan", "/usr/bin/systemctl status", "SHA256:abc"],
            "/console/dostep/okno/w2": ["Przedłużenie", "jednorazowo przez dostawcę (v-jan) o 4 h",
                                        "onboarding: phase B needs more time"],
            "/console/funkcje": ["Asystent AI", "Kalendarze ICS", "obserwacja", "1.5.0"],
            "/console/osoby": ["Dodaj osobę", "Do połączenia", "anna.nowak", "Połącz z osobą"],
            "/console/osoby/urzadzenia": ["biuro-laptop", "bez przypisanej osoby", "Przypisz"],
            "/console/osoby/byle": ["Nikt jeszcze nie odszedł"],
            "/console/osoby/dodaj": ["Kto to jest?", "Szczegóły: login"],
            "/console/osoby/polacz?login=anna.nowak": ["Połącz z osobą", "anna.nowak"],
            "/console/osoby/urzadzenia/5/przypisz": ["biuro-laptop", "nie ma przypisanej osoby"],
            "/console/osoby/urzadzenia/5/odlacz": ["Odłącz urządzenie"],
            "/console/odzyskiwanie": ["Kopia nocna", "Test odtworzenia", "Pakiet odzyskiwania", "Pełny eksport serwera",
                                      f"https://{harness.ADMIN_HOST}/admin/eksport-danych"],
            "/console/odzyskiwanie/pakiet": ["Zanim zaczniesz", "Proces jest jednorazowy", "zgłoś dostawcy"],
            "/console/moje-konto": ["Obecne hasło", "Nowy kod do aplikacji"],
            "/console/bezpieczenstwo": ["Blokada tymczasowa", "Czarna skrzynka", "nie jest skonfigurowana",
                                        "Kogo powiadomić", "UODO", "Inspektor Ochrony Danych", "Dziennik zmian"],
        }
        for path, needles in expectations.items():
            with self.subTest(path=path):
                status, _, html = b.request("GET", path)
                self.assertEqual(status, 200, html[:300])
                self.assertNotIn("<script>", html)
                for needle in needles:
                    self.assertIn(needle, html)
        self.assertEqual(b.request("GET", "/console/nie-ma")[0], 404)
        self.assertEqual(b.request("GET", "/console/studio")[0], 404)
        self.assertEqual(b.request("GET", "/console/dostep/okno/..%2F..%2Fetc")[0], 404)
        for gone in ("/console/urzadzenia", "/console/konta", "/console/konto-crm", "/console/kontakty",
                     "/console/wydania", "/console/eksport", "/console/haslo", "/console/osoby/nikt"):
            self.assertEqual(b.request("GET", gone)[0], 404, gone)
        # the menu of 0.3.0: seven entries in three groups, dots for things that wait
        _, _, html = b.request("GET", "/console/")
        nav = re.search(r'<nav class="nav".*?</nav>', html, re.S).group(0)
        self.assertEqual(re.findall(r'<div class="group">([^<]+)</div>', nav), ["Biuro", "Ochrona", "Serwer"])
        self.assertEqual(len(re.findall(r"<a href=", nav)), 7)
        self.assertIn('class="dot bad"', nav)
        self.assertIn("Moje konto (hasło, kod)", html)

    def test_access_page_shows_the_vendor_extension_of_the_bootstrap_window(self):
        self.write_status()
        self.tree.write_json(contract.STATUS_DIR + "/breakglass.json", {
            "v": 1, "component": "breakglass", "ts": "2026-11-21T10:00:00Z", "ok": True, "active": True,
            "window_id": "20261121T100000Z-abcdef", "actor": {"kind": "bootstrap", "id": "v-jan"},
            "reason": "bootstrap: pierwsza instalacja", "started_at": "2026-11-21T04:00:00Z",
            "expires_at": "2026-11-21T14:00:00Z",
            "extended": {"at": "2026-11-21T09:00:00Z", "actor": {"kind": "vendor", "id": "v-jan"}, "hours": 4,
                         "reason": "<b>faza B</b> potrzebuje więcej czasu",
                         "expires_at_before": "2026-11-21T10:00:00Z", "seq": 7}}, mode=0o644)
        b = self.browser()
        self.login(b)
        status, _, html = b.request("GET", "/console/dostep")
        self.assertEqual(status, 200, html[:300])
        self.assertIn("Dostawca (v-jan) jednorazowo przedłużył to okno pierwszej instalacji o 4 h", html)
        self.assertIn("&lt;b&gt;faza B&lt;/b&gt; potrzebuje więcej czasu", html)

    def test_releases_page_warns_when_installed_release_is_yanked(self):
        self.write_status()
        path = self.tree.p(contract.STATUS_DIR + "/update.json")
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        b = self.browser()
        self.login(b)
        _status, _, html = b.request("GET", "/console/aktualizacje")
        self.assertNotIn("zostało wycofane przez dostawcę", html)
        doc.update(upd="yanked", ok=False, yanked=True, yanked_reason="Błąd migracji <b>kontaktów</b>")
        self.tree.write_json(contract.STATUS_DIR + "/update.json", doc, mode=0o644)
        status, _, html = b.request("GET", "/console/aktualizacje")
        self.assertEqual(status, 200, html[:300])
        self.assertIn("Zainstalowane wydanie 1.4.0 zostało wycofane przez dostawcę.", html)
        self.assertIn("Błąd migracji &lt;b&gt;kontaktów&lt;/b&gt;", html)
        self.assertIn("zainstalowane wydanie wycofane przez dostawcę", html)
        self.assertIn("Serwer nie wycofuje go sam", html)

    def test_approve_and_features_from_the_panel(self):
        self.write_status()
        self.tree.fake(contract.CLI_UPDATE, {"approve": {"rc": 0, "stdout": {"ok": True, "code": "approved",
                                                                              "message": "OK", "data": {}}}})
        b = self.browser()
        self.login(b)
        self.action(b, "/console/aktualizacje/zatwierdz", {"release": "1.5.0", "manifest_sha256": "c" * 64,
                                                      "not_before": "2026-11-23T03:00"})
        argv = self.tree.calls(contract.CLI_UPDATE)[-1]["argv"]
        self.assertEqual(argv[:7], ["approve", "--release", "1.5.0", "--manifest-sha256", "c" * 64,
                                    "--not-before", "2026-11-23T02:00:00Z"])  # Warsaw (CET) -> UTC
        self.action(b, "/console/aktualizacje/zatwierdz", {"release": "1.5.0", "manifest_sha256": "c" * 64,
                                                      "install_now": "true"})
        argv = self.tree.calls(contract.CLI_UPDATE)[-1]["argv"]
        self.assertEqual(argv[:6], ["approve", "--release", "1.5.0", "--manifest-sha256", "c" * 64, "--install-now"])
        calls = len(self.tree.calls(contract.CLI_UPDATE))
        before = self.spool_count()
        status, headers, _ = self.action(b, "/console/aktualizacje/zatwierdz", {
            "release": "1.5.0", "manifest_sha256": "c" * 64, "install_now": "true", "not_before": "2026-11-23T03:00"})
        self.assertEqual((status, headers["Location"]), (303, "/console/aktualizacje"))
        _, _, html = b.request("GET", "/console/aktualizacje")
        self.assertIn("wyklucza pole", html)
        self.assertEqual((self.spool_count(), len(self.tree.calls(contract.CLI_UPDATE))), (before, calls))
        self.action(b, "/console/funkcje", {"feature": "ics", "enabled": "true",
                                            "ics_hosts": "Kalendarz.Example.pl\n\nsejm.example.pl\n"})
        doc = harness.store.read_json(self.tree.p(contract.FEATURES))
        self.assertEqual(doc["ics_hosts"], ["kalendarz.example.pl", "sejm.example.pl"])
        self.assertTrue(doc["features"]["ics"])
        _, _, html = b.request("GET", "/console/funkcje")
        for name in ("ai_provider_anthropic", "ai_provider_mistral", "newsletter_provider_getresponse",
                     "newsletter_provider_resend"):
            self.assertIn(f'name="{name}"', html)
        self.assertIn("Mistral AI (UE, Francja)", html)
        before = self.spool_count()
        self.action(b, "/console/funkcje", {"feature": "ai", "enabled": "true", "ai_providers": "1"})
        _, _, html = b.request("GET", "/console/funkcje")
        self.assertIn("co najmniej jednego dostawcę", html)
        self.assertEqual(self.spool_count(), before, "no provider ticked: nothing reaches the executor")
        self.action(b, "/console/funkcje", {"feature": "ai", "enabled": "true", "ai_providers": "1",
                                            "ai_provider_mistral": "1"})
        doc = harness.store.read_json(self.tree.p(contract.FEATURES))
        self.assertEqual((doc["features"]["ai"], doc["ai_providers"]), (True, ["mistral"]))
        _, _, html = b.request("GET", "/console/funkcje")
        self.assertIn("Dostawcy z Twoją zgodą: Mistral AI (UE, Francja)", html)
        self.assertIn('name="ai_provider_mistral" value="1" checked', html)


class Setup(PanelCase):
    def setUp(self):
        super().setUp()
        doc = self.tree.ex.users_doc()
        doc["users"] = {}
        self.tree.ex.save_users(doc)

    def test_first_account_from_the_office_device(self):
        code = self.tree.ex.setup_code({"kind": "vendor", "id": "v-jan"})["code"]
        b = self.browser()
        status, _, html = b.request("GET", "/console/logowanie")
        self.assertIn("Załóż pierwsze konto", html)
        status, _, html = b.request("GET", "/console/konfiguracja")
        self.assertEqual(status, 200)
        status, _, html = b.request("POST", "/console/konfiguracja", form={
            "csrf": b.csrf(html), "code": code.lower(), "login": "szef.biura", "display_name": "Szef Biura",
            "password": "bardzo dlugie haslo", "password2": "bardzo dlugie haslo"})
        self.assertEqual(status, 200, html[:500])
        self.assertIn("<svg", html)
        self.assertIn("otpauth", json.dumps(self.tree.result(re.search(r"<code>([0-9A-Z]{26})</code>", html).group(1))))
        self.assertEqual(b.request("GET", "/console/konfiguracja")[0], 303)  # configured now
        status, headers, _ = self.login(b, user="szef.biura", password="bardzo dlugie haslo")
        self.assertEqual((status, headers["Location"]), (303, "/console/"))


class Flows(PanelCase):
    """Guided flows: first-run guide, one-time recovery pack, lockdown and black box, export."""

    def test_first_run_guide_gates_the_panel_until_contacts_pack_and_posel(self):
        os.unlink(self.tree.p(contract.ONBOARDING_FILE))
        self.tree.fake(contract.CLI_STACK, {"crm-accounts list": {"rc": 0, "stdout": {
            "ok": True, "accounts": [], "resend": False, "posel_configured": False}}})
        self.tree.ex.refresh_snapshot()
        b = self.browser()
        self.login(b)
        for path in ("/console/", "/console/aktualizacje", "/console/funkcje"):
            status, headers, _ = b.request("GET", path)
            self.assertEqual((status, headers["Location"]), (303, "/console/start/witaj"))
        for path in ("/console/start/ustawienia", "/console/bezpieczenstwo", "/console/odzyskiwanie/pakiet",
                     "/console/osoby/dodaj"):
            self.assertEqual(b.request("GET", path)[0], 200, path)
        _, _, html = b.request("GET", "/console/start/ustawienia")
        self.assertIn("włączone domyślnie", html)  # defaults are labelled as such
        _, _, html = b.request("GET", "/console/start/posel")
        self.assertIn("To robi się raz. Kolejnych Posłów nie dodaje się w panelu.", html)
        self.assertIn('href="/console/osoby/dodaj?rola=posel&amp;back=start/posel"', html)
        _, _, html = b.request("GET", "/console/start/odzyskiwanie")
        self.assertIn("obowiązkowy", html)
        self.assertNotIn("Pomiń", html)
        self.assertNotIn('href="/console/start/ustawienia">Dalej', html)  # no way around the pack
        status, headers, _ = self.action(b, "/console/start/zakoncz", {})
        self.assertEqual((status, headers["Location"]), (303, "/console/start/koniec"))  # contacts missing
        self.action(b, "/console/bezpieczenstwo/kontakty", {
            "primary_name": "Jan Kowalski", "primary_email": "jan@example.pl", "primary_phone": "",
            "back": "start/kontakty"})
        status, headers, _ = self.action(b, "/console/start/zakoncz", {})
        self.assertEqual((status, headers["Location"]), (303, "/console/start/koniec"))  # recovery pack missing
        self.tree.ex.write_console_file(self.tree.p(contract.RECOVERY_STATE_FILE), {"v": 1, "state": "confirmed"})
        status, headers, _ = self.action(b, "/console/start/zakoncz", {})
        _, _, html = self.follow(b, headers["Location"])
        self.assertIn("Najpierw dodaj konto Posła", html)  # refused by the executor
        self.assertFalse(os.path.exists(self.tree.p(contract.ONBOARDING_FILE)))
        self.tree.fake(contract.CLI_STACK, {"crm-accounts list": {"rc": 0, "stdout": {
            "ok": True, "accounts": [], "resend": False, "posel_configured": True}}})
        status, headers, _ = self.action(b, "/console/start/zakoncz", {})
        status, headers, _ = self.follow(b, headers["Location"])
        self.assertEqual((status, headers["Location"]), (303, "/console/"))
        self.assertEqual(b.request("GET", "/console/aktualizacje")[0], 200)
        status, headers, _ = b.request("GET", "/console/osoby/dodaj?rola=posel")  # only in the first setup
        self.assertEqual((status, headers["Location"]), (303, "/console/osoby"))
        self.assertIn("tylko w pierwszej konfiguracji", b.request("GET", "/console/osoby")[2])

    def test_recovery_pack_guided_once(self):
        b = self.browser()
        self.login(b)
        status, headers, _ = b.request("GET", "/console/odzyskiwanie/kod")
        self.assertEqual((status, headers["Location"]), (303, "/console/odzyskiwanie/pakiet"))  # info step first
        self.assertEqual(b.request("GET", "/console/odzyskiwanie/kod?rozumiem=1")[0], 200)
        status, headers, _ = self.action(b, "/console/odzyskiwanie", {"rozumiem": "1"})
        location = headers["Location"]
        status, _, html = self.follow(b, location)
        self.assertIn('class="secret words blurred"', html)  # passphrase hidden until revealed
        self.assertIn("data-autodownload", html)
        rid = location.rsplit("/", 1)[1]
        status, headers, _ = b.request("GET", f"/console/zadania/{rid}/plik/zip")
        self.assertEqual((status, headers["Content-Type"]), (200, "application/zip"))
        archive = zipfile.ZipFile(io.BytesIO(b.raw))
        names = archive.namelist()
        self.assertEqual(len(names), 3, names)
        self.assertNotIn(b"jeden dwa trzy", b"".join(archive.read(n) for n in names))  # never the passphrase
        sha = self.tree.result(rid)["data"]["sha256"]
        status, headers, _ = self.action(b, "/console/odzyskiwanie/potwierdz", {"sha256": sha, "rid": rid})
        self.assertEqual(headers["Location"], f"/console/zadania/{rid}")  # checkbox missing: stay on the page
        status, headers, _ = self.action(b, "/console/odzyskiwanie/potwierdz",
                                         {"sha256": sha, "rid": rid, "zapisane": "1"})
        status, headers, _ = self.follow(b, headers["Location"])
        self.assertEqual(headers["Location"], "/console/odzyskiwanie")
        _, _, html = b.request("GET", "/console/odzyskiwanie")
        self.assertNotIn("Pakiet odzyskiwania nie jest zapisany", html)  # the red banner is gone
        _, _, html = b.request("GET", "/console/odzyskiwanie/pakiet")
        self.assertIn("Ponowne uruchomienie procesu nie jest możliwe", html)
        self.assertNotIn("Zanim zaczniesz", html)
        self.assertEqual(b.request("GET", f"/console/zadania/{rid}/plik/zip")[0], 404)

    def test_lockdown_banner_and_black_box_confirmation(self):
        self.tree.write_json(contract.STATUS_DIR + "/lockdown.json", {
            "v": 1, "component": "lockdown", "ts": "2026-12-01T10:00:00Z", "ok": True, "mode": "normal",
            "blackbox_available": True})
        self.tree.fake(contract.CLI_LOCKDOWN, {"blackbox": {"rc": 0, "stdout": {"mode": "blackbox", "state": "sealing"}}})
        b = self.browser()
        self.login(b)
        _, _, html = b.request("GET", "/console/bezpieczenstwo/czarna-skrzynka")
        self.assertIn("Czy na pewno chcesz włączyć tryb czarnej skrzynki?", html)
        self.assertIn("Nikt nie może się zalogować", html)
        before = self.spool_count()
        status, headers, _ = self.action(b, "/console/bezpieczenstwo/czarna-skrzynka",
                                         {"office": "inne", "reason": "Atak na serwer biura"})
        self.assertEqual(headers["Location"], "/console/bezpieczenstwo/czarna-skrzynka")
        self.assertEqual(self.spool_count(), before)  # a wrong slug never reaches the executor
        self.action(b, "/console/bezpieczenstwo/czarna-skrzynka", {"office": "Example", "reason": "Atak na serwer biura"})
        self.assertEqual(self.tree.calls(contract.CLI_LOCKDOWN)[-1]["argv"][:3], ["blackbox", "--office", "example"])
        self.tree.write_json(contract.STATUS_DIR + "/lockdown.json", {
            "v": 1, "component": "lockdown", "ts": "2026-12-01T10:00:00Z", "ok": False, "mode": "blackbox",
            "since": "2026-12-01T10:00:00Z", "blackbox": {"state": "sealing"}})
        status, headers, html = b.request("GET", "/console/")
        self.assertEqual(status, 503)
        self.assertIn("trybie czarnej skrzynki", html)
        self.assertEqual(self.browser().request("GET", "/console/logowanie")[0], 503)  # nobody signs in
        self.tree.write_json(contract.STATUS_DIR + "/lockdown.json", {
            "v": 1, "component": "lockdown", "ts": "2026-12-01T10:00:00Z", "ok": False, "mode": "lockdown",
            "since": "2026-12-01T10:00:00Z", "reason": "Phishing", "blackbox_available": True})
        self.assertEqual(b.request("GET", "/console/")[0], 303)  # every session ended with the black box
        self.login(b)
        _, _, html = b.request("GET", "/console/osoby")
        self.assertIn("Blokada tymczasowa od", html)
        _, _, html = b.request("GET", "/console/bezpieczenstwo")
        self.assertIn("Zdejmij blokadę", html)

    def test_export_progress_and_download_only_for_its_owner(self):
        b = self.browser()
        self.login(b)
        status, headers, _ = self.action(b, "/console/eksport", {})
        status, headers, _ = self.follow(b, headers["Location"])
        eid = headers["Location"].rsplit("/", 1)[1]
        self.assertEqual(headers["Location"], f"/console/eksport/{eid}")
        directory = contract.EXPORT_DIR + "/" + eid
        self.tree.write_json(directory + "/result.json", {"v": 1, "id": eid, "state": "running"}, mode=0o640,
                             gid=self.tree.gid)
        _, _, html = b.request("GET", f"/console/eksport/{eid}")
        self.assertIn('http-equiv="refresh"', html)
        payload = b"age-encrypted-export" * 1000
        with open(self.tree.p(directory + "/legatto-eksport.tar.age"), "wb") as handle:
            handle.write(payload)
        os.chown(self.tree.p(directory + "/legatto-eksport.tar.age"), 0, self.tree.gid)
        os.chmod(self.tree.p(directory + "/legatto-eksport.tar.age"), 0o640)
        self.tree.write_json(directory + "/result.json", {
            "v": 1, "id": eid, "state": "ready", "file": "legatto-eksport.tar.age", "bytes": len(payload),
            "sha256": "a" * 64, "password": "raz dwa trzy cztery piec szesc siedem osiem dziewiec dziesiec",
            "finished_at": "2026-12-01T10:00:00Z"}, mode=0o640, gid=self.tree.gid)
        _, _, html = b.request("GET", f"/console/eksport/{eid}")
        self.assertIn("raz dwa trzy", html)
        status, headers, body = b.request("GET", f"/console/eksport/{eid}/plik")
        self.assertEqual((status, int(headers["Content-Length"])), (200, len(payload)))
        other = self.browser(STAFF_IP)
        self.login(other, user="anna")
        for path in (f"/console/eksport/{eid}", f"/console/eksport/{eid}/plik"):
            status, _, html = other.request("GET", path)
            self.assertEqual(status, 404)
            self.assertNotIn("raz dwa trzy", html)



class PeoplePages(PanelCase):
    """„Osoby”: the wizard, the card shown once, iPhone approval, person details and taking access away."""

    TOKEN = "feedc0ffee0123456789"
    LINK = f"https://app.legatto-example.example/auth/v1/verify?token={TOKEN}&type=invite&redirect_to=x"
    CRM_ID = "6b1f0000-0000-4000-8000-000000000001"
    AUTH_ID = "hskey-authreq-" + "Ab_-" * 6

    def setUp(self):
        super().setUp()
        self.tree.write_json(contract.STAFF_FILE, {"v": 1, "staff": []}, mode=0o640, gid=self.tree.gid)
        stack = {"crm-accounts list": {"rc": 0, "stdout": {
                     "ok": True, "resend": True, "posel_configured": True,
                     "accounts": [{"id": self.CRM_ID, "email": "anna@example.pl", "full_name": "Anna Nowak",
                                   "role": "pracownik", "is_active": True, "password_set": False}]}},
                 "crm-accounts create": {"rc": 0, "stdout": {"ok": True, "id": self.CRM_ID, "link": self.LINK,
                                                             "emailed": True}},
                 "crm-accounts remove": {"rc": 20, "stdout": {"ok": False, "error": "error", "message": "x"}}}
        self.tree.fake(contract.CLI_STACK, stack)
        self.tree.fake(contract.CLI_TAILNET, {
            "enroll": {"rc": 0, "stdout": {"kind": "office-device", "user": None, "tags": ["tag:office-device"],
                                           "key": "hskey-auth-cardkey", "key_id": "8",
                                           "expires_at": "2026-12-10T10:00:00Z",
                                           "login_server": "https://vpn.legatto-example.example"}},
            "approve": {"rc": 0, "stdout": {"node_id": "12", "name": "iPhone Piotra", "user": "piotr", "tags": []}},
            "nodes": {"rc": 0, "stdout": {"nodes": [
                {"id": "7", "name": "anna-telefon", "user": "anna", "tags": [], "ip4": "100.64.0.7",
                 "ip6": "fd7a:115c:a1e0::7", "online": True, "last_seen": None, "expiry": None}]}}})
        self.tree.ex.refresh_snapshot()

    def wizard_post(self, b, step, **fields):
        _, _, html = b.request("GET", f"/console/osoby/dodaj?krok={step}")
        return b.request("POST", "/console/osoby/dodaj", form=dict(fields, krok=str(step), csrf=b.csrf(html)))

    def register(self, login, **extra):
        doc = self.tree.ex.people_doc()
        person = self.tree.ex.new_person(login, login.title() + " Testowa", f"{login}@example.pl", "pracownik",
                                         False, self.CRM_ID, "szef")
        person.update(extra)
        doc["people"][login] = person
        self.tree.ex.save_people(doc)

    def test_wizard_creates_a_person_and_shows_the_card_once(self):
        b = self.browser()
        self.login(b)
        self.assertEqual(b.request("GET", "/console/osoby/dodaj")[0], 200)
        status, headers, _ = self.wizard_post(b, 1, full_name="Katarzyna  Mazur", email=" Kasia@Example.PL ", login="")
        self.assertEqual((status, headers["Location"]), (303, "/console/osoby/dodaj?krok=2"))
        self.wizard_post(b, 2, role="administrator")
        status, headers, _ = self.wizard_post(b, 3, device="android", device_label="telefon", key_ttl="24h")
        self.assertEqual(headers["Location"], "/console/osoby/dodaj?krok=4")
        _, _, html = b.request("GET", "/console/osoby/dodaj?krok=4")
        for needle in ("Sprawdź i utwórz", "katarzyna.mazur", "kasia@example.pl", "ważny 24 godziny",
                       "Konto w panelu biura", "Wyślij link do CRM także e-mailem", "Pokażemy ją tylko raz"):
            self.assertIn(needle, html)
        self.tree.forget_step("szef")
        status, headers, _ = b.request("POST", "/console/osoby/dodaj/utworz", form={
            "csrf": b.csrf(html), "totp": self.tree.totp("szef"), "send_email": "1"})
        location = headers["Location"]
        status, _, html = self.follow(b, location)
        self.assertEqual(status, 200, html[:400])
        result = self.tree.result(location.rsplit("/", 1)[1])
        for needle in ("Ustawienie hasła do CRM", "Drukuj kartę", "data-print", "Twój dostęp do systemów biura",
                       "nie drukuje się", result["data"]["panel"]["initial_password"], "katarzyna.mazur",
                       "Ten sam link wysłano też e-mailem", "Przekazane — zamknij kartę"):
            self.assertIn(needle, html)
        self.assertNotIn("hskey-auth-cardkey", html.replace(" ", ""))  # the key only as a QR code
        self.assertGreaterEqual(html.count("<svg"), 5)  # codes A–E
        call = [c["argv"] for c in self.tree.calls(contract.CLI_STACK) if c["argv"][1] == "create"][-1]
        self.assertEqual(call[2:], ["--email=kasia@example.pl", "--full-name=Katarzyna Mazur", "--role=administrator",
                                    "--send-email", "--actor=szef", "--json"])
        other = self.browser()
        self.login(other, user="anna")
        status, _, html = self.follow(other, location)
        self.assertEqual(status, 404)
        self.assertNotIn(self.TOKEN, html)
        self.assertEqual(b.request("GET", "/console/osoby/dodaj?krok=4")[1]["Location"], "/console/osoby/dodaj?krok=1")
        self.tree.clock_offset = contract.SENSITIVE_RESULT_TTL_SECONDS + 1
        self.tree.ex.prune()
        self.tree.clock_offset = 0
        self.assertNotIn(self.TOKEN, self.follow(b, location)[2])
        for directory in (contract.REQUESTS_RESULTS, contract.REQUESTS_ARCHIVE):
            for name in os.listdir(self.tree.p(directory)):
                with open(os.path.join(self.tree.p(directory), name), encoding="utf-8") as handle:
                    self.assertNotIn(self.TOKEN, handle.read(), name)
        _, _, html = b.request("GET", "/console/osoby/katarzyna.mazur")
        self.assertIn("Czeka na hasło do CRM", b.request("GET", "/console/osoby")[2])
        self.assertIn("Nowe hasło startowe", html)

    def test_wizard_keeps_errors_in_the_wizard(self):
        b = self.browser()
        self.login(b)
        b.request("GET", "/console/osoby/dodaj")
        status, headers, _ = b.request("GET", "/console/osoby/dodaj?krok=3")
        self.assertEqual(headers["Location"], "/console/osoby/dodaj?krok=1")
        before = self.spool_count()
        status, headers, _ = self.wizard_post(b, 1, full_name="Anna Nowak", email="nie-email", login="")
        self.assertEqual(headers["Location"], "/console/osoby/dodaj?krok=1")
        self.assertIn("poprawny adres e-mail", b.request("GET", "/console/osoby/dodaj?krok=1")[2])
        status, headers, _ = self.wizard_post(b, 1, full_name="Anna Nowak", email="a@example.pl", login="anna")
        self.assertIn("jest już zajęty", b.request("GET", "/console/osoby/dodaj?krok=1")[2])  # console account anna
        self.assertEqual(self.spool_count(), before)  # answers never reach the executor before the last step

    def test_iphone_approval_with_a_pasted_address(self):
        self.register("piotr", waiting=[{"kind": "iphone", "label": "", "since": "2026-12-09T10:00:00Z"}])
        b = self.browser()
        self.login(b)
        self.assertIn("Zatwierdź telefon", b.request("GET", "/console/")[2])  # waiting device on the dashboard
        _, _, html = b.request("GET", "/console/osoby/piotr/zatwierdz?urzadzenie=iphone")
        self.assertIn("Zatwierdzaj tylko urządzenie, które widzisz", html)
        self.assertIn("vpn", html)
        before = self.spool_count()
        status, headers, _ = self.action(b, "/console/osoby/zatwierdz", {
            "login": "piotr", "device": "iphone", "device_label": "", "auth_code": "1234"})
        self.assertEqual(self.spool_count(), before)
        self.assertIn("Nie rozpoznaję kodu", self.follow(b, headers["Location"])[2])
        status, headers, _ = self.action(b, "/console/osoby/zatwierdz", {
            "login": "piotr", "device": "iphone", "device_label": "",
            "auth_code": f" https://vpn.legatto-example.example/register/{self.AUTH_ID} "})
        _, _, html = self.follow(b, headers["Location"])
        self.assertIn("iPhone Piotra", html)
        self.assertIn("Nowy link do CRM", html)  # no CRM password yet
        argv = [c["argv"] for c in self.tree.calls(contract.CLI_TAILNET) if c["argv"][0] == "approve"][-1]
        self.assertEqual(argv[:3], ["approve", "--auth-id", self.AUTH_ID])
        self.assertEqual(self.tree.ex.people_doc()["people"]["piotr"]["waiting"], [])

    def test_details_and_taking_access_away_per_system(self):
        self.register("anna", devices={})
        b = self.browser()
        self.login(b)
        _, _, html = b.request("GET", "/console/osoby/anna")
        for needle in ("Anna Testowa", "czeka na hasło", "Nowy link do CRM", "Odbierz dostęp", "anna-telefon",
                       "Zmień rolę", "Zgubiony telefon: wyłącz 2FA w CRM i daj nowy link"):
            self.assertIn(needle, html)
        self.assertIn('action="/console/osoby/reset-2fa"', b.request("GET", "/console/osoby/anna/2fa")[2])
        _, _, html = b.request("GET", "/console/osoby/anna/odbierz")
        for needle in ("Zgubione albo skradzione urządzenie", "Osoba kończy pracę w biurze", "Przerwa (urlop, choroba)",
                       'name="node_7"'):
            self.assertIn(needle, html)
        status, headers, _ = self.action(b, "/console/osoby/odbierz", {"login": "anna", "mode": "all"})
        _, _, html = self.follow(b, headers["Location"])
        self.assertIn("Nie udało się: konto w crm", html)
        self.assertIn("Urządzenia są już odłączone", html)
        self.assertIn("Spróbuj ponownie", html)
        self.assertIn("Dokończ odbieranie", b.request("GET", "/console/osoby/byle")[2])
        self.register("szef", role="administrator", panel=True)
        _, _, html = b.request("GET", "/console/osoby/szef/odbierz")
        self.assertNotIn("Osoba kończy pracę w biurze", html)  # never yourself
        self.assertIn("Nie możesz odebrać dostępu sobie", html)


class SessionStore(unittest.TestCase):
    def test_idle_absolute_and_ip(self):
        now = [1_000_000.0]
        sessions = web.Sessions(lambda: now[0])
        token, _ = sessions.create("szef", "Szef", OFFICE_IP, False)
        self.assertIsNotNone(sessions.get(token, OFFICE_IP))
        now[0] += web.SESSION_IDLE_SECONDS - 1
        self.assertIsNotNone(sessions.get(token, OFFICE_IP))
        now[0] += web.SESSION_IDLE_SECONDS + 1
        self.assertIsNone(sessions.get(token, OFFICE_IP))
        token, _ = sessions.create("szef", "Szef", OFFICE_IP, False)
        for _ in range(int(web.SESSION_MAX_SECONDS / (web.SESSION_IDLE_SECONDS - 60)) + 1):
            now[0] += web.SESSION_IDLE_SECONDS - 60
            sessions.get(token, OFFICE_IP)
        self.assertIsNone(sessions.get(token, OFFICE_IP))
        token, _ = sessions.create("szef", "Szef", OFFICE_IP, False)
        self.assertIsNone(sessions.get(token, STAFF_IP))
        self.assertIsNone(sessions.get(token, OFFICE_IP))
        self.assertIsNone(sessions.get("x" * 200, OFFICE_IP))

    def test_tokens_are_stored_hashed(self):
        sessions = web.Sessions(time.time)
        token, _ = sessions.create("szef", "Szef", OFFICE_IP, False)
        self.assertNotIn(token, sessions.items)
        self.assertGreaterEqual(len(token), 43)


if __name__ == "__main__":
    unittest.main()
