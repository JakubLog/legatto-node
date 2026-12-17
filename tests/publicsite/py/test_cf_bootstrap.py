"""legatto-cf-bootstrap against a fake Cloudflare API reached through a
CONNECT proxy with a throwaway CA (pinned bundle): resources, IP-filtered
tokens straight into the credstore, nothing secret on stdout/stderr."""

from __future__ import annotations

import json
import select
import socket
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fixture import SBIN, Harness

BOOTSTRAP_TOKEN = "bootstrapTOKEN_abcdefghijklmnopqrstuvwxyz0123"
ACCOUNT = "1" * 32
ZONE = "2" * 32

# Path prefix (after /client/v4) -> permission of the bootstrap token template that
# the fake checks; the first match wins.
PERMISSION_OF = (
    (f"/accounts/{ACCOUNT}/tokens/verify", None),
    (f"/accounts/{ACCOUNT}/tokens", "Account API Tokens Edit"),
    (f"/accounts/{ACCOUNT}/queues", "Queues Edit"),
    (f"/accounts/{ACCOUNT}/pages", "Pages Edit"),
    (f"/accounts/{ACCOUNT}/workers/scripts", "Workers Scripts Edit"),
    (f"/accounts/{ACCOUNT}/challenges/widgets", "Turnstile Edit"),
    (f"/accounts/{ACCOUNT}/roles", "Account Settings Read"),
    (f"/zones/{ZONE}/dns_records", "DNS Edit"),
    (f"/zones/{ZONE}/workers/routes", "Workers Routes Edit"),
    ("/zones", "Zone Read"),
)
TEMPLATE = [perm for _, perm in PERMISSION_OF if perm]
INVALID_TOKEN = [{"code": 1000, "message": "Invalid API Token"}]


class FakeCf:
    def __init__(self) -> None:
        self.queues: list[dict] = []
        self.consumers: dict[str, list] = {}
        self.widgets: list[dict] = []
        self.projects: dict[str, list] = {}
        self.dns: list[dict] = []
        self.tokens: list[dict] = []
        self.deleted: list[str] = []
        self.requests: list[tuple[str, str, dict | None]] = []
        self.seq = 0
        self.token_kind = "user"        # "account": an account-owned token (Manage Account > API Tokens)
        self.token_status = "active"
        self.denied: set[str] = set()   # permissions missing from the bootstrap token
        self.zone_visible = True        # False: the zone is not in the token's Zone Resources
        self.seen_ip: str | None = None  # set: the token's client IP filter refuses this address

    def writes(self) -> list[tuple[str, str]]:
        return [(m, p) for m, p, _ in self.requests if m != "GET"]

    def next_id(self) -> str:
        self.seq += 1
        return f"{self.seq:032x}"

    def handle(self, method: str, path: str, auth: str, body: dict | None) -> tuple:
        self.requests.append((method, path, body))
        if auth != f"Bearer {BOOTSTRAP_TOKEN}":
            return 403, None
        if self.seen_ip:
            return 403, None, [{"code": 9109, "message": f"Cannot use the access token from location: {self.seen_ip}"}]
        p = path.split("?")[0]
        a = f"/client/v4/accounts/{ACCOUNT}"
        if p == "/client/v4/user/tokens/verify":
            if self.token_kind != "user":
                return 401, None, INVALID_TOKEN
            return 200, {"id": "bootstrap-token-id", "status": self.token_status}
        if p == "/client/v4/user/tokens/bootstrap-token-id" and method == "DELETE":
            self.deleted.append("bootstrap-token-id")
            return 200, {"id": "bootstrap-token-id"}
        perm = next((perm for prefix, perm in PERMISSION_OF if p.startswith("/client/v4" + prefix)), None)
        if perm in self.denied:
            return 403, None, [{"code": 10000, "message": "Authentication error"}]
        if p in (f"{a}/roles", f"{a}/workers/scripts", f"/client/v4/zones/{ZONE}/workers/routes"):
            return 200, []
        if p == "/client/v4/accounts":
            return 200, [{"id": ACCOUNT, "name": "Biuro"}]
        if p == "/client/v4/zones":
            visible = self.zone_visible and "name=posel-kowalski.pl" in path
            return 200, [{"id": ZONE, "name": "posel-kowalski.pl"}] if visible else []
        if p == f"{a}/queues" and method == "GET":
            return 200, self.queues
        if p == f"{a}/queues" and method == "POST":
            q = {"queue_id": self.next_id(), "queue_name": body["queue_name"], "settings": body["settings"]}
            self.queues.append(q)
            return 200, q
        if p.startswith(f"{a}/queues/") and p.endswith("/consumers"):
            qid = p.split("/")[-2]
            if method == "POST":
                self.consumers.setdefault(qid, []).append(body)
            return 200, self.consumers.get(qid, [])
        if p == f"{a}/challenges/widgets" and method == "GET":
            return 200, self.widgets
        if p == f"{a}/challenges/widgets" and method == "POST":
            w = {**body, "sitekey": "0x4AAAAAAAsitekey", "secret": "0x4AAAAAAAturnstileSECRET"}
            self.widgets.append({k: v for k, v in w.items() if k != "secret"})
            return 200, w
        if p.endswith("/rotate_secret"):
            return 200, {"sitekey": "0x4AAAAAAAsitekey", "secret": "0x4AAAAAAArotatedSECRET"}
        if p.startswith(f"{a}/pages/projects"):
            parts = p[len(f"{a}/pages/projects"):].strip("/").split("/")
            if parts == [""] and method == "POST":
                self.projects[body["name"]] = []
                return 200, {"name": body["name"], "subdomain": f"{body['name']}.pages.dev"}
            if parts == [""]:
                return 200, [{"name": n, "subdomain": f"{n}.pages.dev", "domains": [d["name"] for d in ds]}
                             for n, ds in self.projects.items()]
            name = parts[0]
            if name not in self.projects:
                return 404, None
            if len(parts) == 2:
                if method == "POST":
                    self.projects[name].append(body)
                return 200, self.projects[name]
            return 200, {"name": name, "subdomain": f"{name}.pages.dev"}
        if p == f"/client/v4/zones/{ZONE}/dns_records" and method == "GET":
            return 200, [r for r in self.dns if f"name={r['name']}" in path]
        if p == f"/client/v4/zones/{ZONE}/dns_records" and method == "POST":
            self.dns.append({**body, "id": self.next_id()})
            return 200, self.dns[-1]
        if p == f"{a}/tokens/permission_groups":
            names = ["Queues Write", "Pages Write", "Workers Scripts Write", "Workers Routes Write", "DNS Write", "Zone Read"]
            return 200, [{"id": f"pg-{i}", "name": n} for i, n in enumerate(names)]
        if p == f"{a}/tokens" and method == "GET":
            return 200, [{"id": t["id"], "name": t["name"]} for t in self.tokens]
        if p == f"{a}/tokens" and method == "POST":
            t = {**body, "id": self.next_id(), "value": f"officeTOKEN{self.seq:040d}"}
            self.tokens.append(t)
            return 200, t
        if p == f"{a}/tokens/verify":
            if self.token_kind != "account":
                return 401, None, INVALID_TOKEN
            return 200, {"id": "bootstrap-token-id", "status": self.token_status}
        if p.startswith(f"{a}/tokens/") and method == "DELETE":
            tid = p.rsplit("/", 1)[1]
            self.deleted.append(tid)
            self.tokens = [t for t in self.tokens if t["id"] != tid]
            return 200, {"id": tid}
        return 404, None


def make_pki(tmp: Path) -> tuple[Path, Path, Path]:
    def run(*args: str) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True)

    (tmp / "ca.ext").write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                              "subjectKeyIdentifier=hash\n")
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp / "ca.key"), "-out", str(tmp / "ca.csr"), "-subj", "/CN=test CA")
    run("x509", "-req", "-in", str(tmp / "ca.csr"), "-signkey", str(tmp / "ca.key"), "-sha256", "-out", str(tmp / "ca.pem"),
        "-days", "2", "-extfile", str(tmp / "ca.ext"))
    run("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(tmp / "leaf.key"), "-out", str(tmp / "leaf.csr"),
        "-subj", "/CN=api.cloudflare.com")
    (tmp / "leaf.ext").write_text("subjectAltName=DNS:api.cloudflare.com\nextendedKeyUsage=serverAuth\n"
                                "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    run("x509", "-req", "-in", str(tmp / "leaf.csr"), "-CA", str(tmp / "ca.pem"), "-CAkey", str(tmp / "ca.key"),
        "-CAcreateserial", "-sha256", "-out", str(tmp / "leaf.pem"), "-days", "2", "-extfile", str(tmp / "leaf.ext"))
    return tmp / "ca.pem", tmp / "leaf.pem", tmp / "leaf.key"


class CfBootstrapTest(Harness):
    def setUp(self) -> None:
        super().setUp()
        for name in list((self.root / "etc/credstore.encrypted").iterdir()):
            name.unlink()
        (self.root / "etc/legatto/publicsite/cloudflare.json").unlink()
        ca, cert, key = make_pki(self.tmp)
        (self.root / "etc/legatto/ca/cloudflare-api.pem").write_bytes(ca.read_bytes())
        self.cf = FakeCf()
        cf = self.cf

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:
                return

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                status, result, *errors = cf.handle(self.command, self.path, self.headers.get("Authorization", ""), body)
                payload = {"success": status < 400,
                           "errors": [] if status < 400 else (errors[0] if errors else [{"code": status, "message": "x"}]),
                           "result": result}
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

        self.api = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.api.socket = context.wrap_socket(self.api.socket, server_side=True)
        self.api_context = context  # read again for every accepted connection
        threading.Thread(target=self.api.serve_forever, daemon=True).start()
        self.connects: list[str] = []
        self.proxy = socket.socket()
        self.proxy.bind(("127.0.0.1", 0))
        self.proxy.listen(8)
        threading.Thread(target=self._proxy_loop, daemon=True).start()
        self.env["HTTPS_PROXY"] = f"http://127.0.0.1:{self.proxy.getsockname()[1]}"

    def _proxy_loop(self) -> None:
        while True:
            try:
                client, _ = self.proxy.accept()
            except OSError:
                return
            threading.Thread(target=self._tunnel, args=(client,), daemon=True).start()

    def _tunnel(self, client: socket.socket) -> None:
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = client.recv(4096)
            if not chunk:
                return
            head += chunk
        target = head.split(b" ")[1].decode()
        self.connects.append(target)
        if target != "api.cloudflare.com:443":
            client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            client.close()
            return
        upstream = socket.create_connection(("127.0.0.1", self.api.server_address[1]))
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        with client, upstream:
            sockets = [client, upstream]
            while True:
                readable, _, _ = select.select(sockets, [], [], 10)
                if not readable:
                    return
                for s in readable:
                    try:
                        data = s.recv(65536)
                        if data:
                            (upstream if s is client else client).sendall(data)
                    except OSError:  # the client aborted the TLS handshake (untrusted CA test)
                        return
                    if not data:
                        return

    def tearDown(self) -> None:
        self.api.shutdown()
        self.api.server_close()
        self.proxy.close()
        super().tearDown()

    def bootstrap(self, *args: str, stdin: str = BOOTSTRAP_TOKEN + "\n") -> tuple[int, dict, str]:
        result = subprocess.run([sys.executable, str(SBIN / "legatto-cf-bootstrap"), *args], input=stdin,
                                capture_output=True, text=True, env=self.env, timeout=120)
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        return result.returncode, json.loads(lines[-1]) if lines else {}, result.stderr

    def test_creates_resources_and_ip_filtered_tokens(self) -> None:
        code, out, err = self.bootstrap()
        self.assertEqual(code, 0, err)
        self.assertEqual(self.connects and set(self.connects), {"api.cloudflare.com:443"})
        self.assertEqual([q["queue_name"] for q in self.cf.queues], ["forms-dlq", "forms"])
        self.assertTrue(all(q["settings"]["message_retention_period"] == 1_209_600 for q in self.cf.queues))
        forms_consumer = self.cf.consumers[out["queue_id"]][0]
        self.assertEqual((forms_consumer["type"], forms_consumer["dead_letter_queue"]), ("http_pull", "forms-dlq"))
        self.assertEqual(self.cf.widgets[0]["domains"], ["posel-kowalski.pl"])
        self.assertEqual(self.cf.projects[out["pages_project"]], [{"name": "posel-kowalski.pl"}])
        # The API, unlike the dashboard, does not create the record of a custom domain.
        self.assertEqual([(r["type"], r["name"], r["content"], r["proxied"]) for r in self.cf.dns],
                         [("CNAME", "posel-kowalski.pl", f"{out['pages_project']}.pages.dev", True)])

        tokens = {t["name"]: t for t in self.cf.tokens}
        self.assertEqual(set(tokens), {"legatto-kowalski-queues", "legatto-kowalski-pages", "legatto-kowalski-dns"})
        for token in tokens.values():
            self.assertEqual(token["condition"], {"request_ip": {"in": ["198.51.100.23/32"]}})
        dns = tokens["legatto-kowalski-dns"]["policies"]
        self.assertEqual([list(p["resources"]) for p in dns], [[f"com.cloudflare.api.account.zone.{ZONE}"]])
        queues = tokens["legatto-kowalski-queues"]["policies"]
        self.assertEqual([list(p["resources"]) for p in queues], [[f"com.cloudflare.api.account.{ACCOUNT}"]])

        store = self.root / "etc/credstore.encrypted"
        for name, purpose in (("legatto-cf-queues-token", "queues"), ("legatto-cf-pages-token", "pages"),
                              ("legatto-cf-dns-token", "dns")):
            self.assertEqual((store / name).read_bytes(), b"FAKE-CREDS\n" + tokens[f"legatto-kowalski-{purpose}"]["value"].encode())
        self.assertEqual(self.cf.deleted, ["bootstrap-token-id"])
        self.assertTrue(out["bootstrap_token_deleted"])

        pending = json.loads((self.root / "var/lib/legatto/worker/secrets-pending.json").read_text())
        self.assertEqual(pending["TURNSTILE_SECRET"], "0x4AAAAAAAturnstileSECRET")
        self.assertEqual(oct((self.root / "var/lib/legatto/worker/secrets-pending.json").stat().st_mode & 0o777), "0o600")
        config = json.loads((self.root / "etc/legatto/publicsite/cloudflare.json").read_text())
        self.assertEqual((config["account_id"], config["zone_id"], config["turnstile"]["sitekey"]),
                         (ACCOUNT, ZONE, "0x4AAAAAAAsitekey"))

        leaked = [BOOTSTRAP_TOKEN, "SECRET", "officeTOKEN", pending["SIGNING_KEY"]]
        visible = json.dumps(out) + err + json.dumps(config)
        for value in leaked:
            self.assertNotIn(value, visible)

    def test_second_run_is_idempotent(self) -> None:
        self.assertEqual(self.bootstrap()[0], 0)
        tokens_before = [t["id"] for t in self.cf.tokens]
        code, out, err = self.bootstrap()
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.cf.queues), 2)
        self.assertEqual(len(self.cf.widgets), 1)
        self.assertEqual(len(self.cf.projects), 1)
        self.assertEqual(len(self.cf.dns), 1)
        self.assertEqual([t["id"] for t in self.cf.tokens], tokens_before)
        self.assertEqual(out["credentials_created"], [])
        self.assertIsNone(out["worker_signer_kid"])

    def test_foreign_site_record_stops_before_tokens(self) -> None:
        # An old A record of the office's previous site must not be overwritten silently.
        self.cf.dns.append({"id": "old", "type": "A", "name": "posel-kowalski.pl", "content": "192.0.2.1"})
        code, _, err = self.bootstrap()
        self.assertNotEqual(code, 0)
        self.assertIn("already has DNS records (A)", err)
        self.assertEqual(self.cf.tokens, [])

    def test_rerun_after_a_partial_run_reuses_the_pages_project(self) -> None:
        # The first run stops at the DNS record after creating the Pages project (cloudflare.json
        # is written only at the end); the rerun must not create a second project, whose custom
        # domain and CNAME would collide with the first one.
        self.cf.dns.append({"id": "old", "type": "A", "name": "posel-kowalski.pl", "content": "192.0.2.1"})
        self.assertEqual(self.bootstrap()[0], 4)
        first = list(self.cf.projects)
        self.cf.dns.clear()
        code, out, err = self.bootstrap()
        self.assertEqual(code, 0, err)
        self.assertEqual(list(self.cf.projects), first)
        self.assertEqual(out["pages_project"], first[0])
        self.assertEqual(self.cf.projects[first[0]], [{"name": "posel-kowalski.pl"}])
        self.assertEqual([r["content"] for r in self.cf.dns], [f"{first[0]}.pages.dev"])

    def assert_refused(self, *expected: str) -> str:
        """Exit 41 with every expected line, nothing written in Cloudflare or on the server."""
        code, out, err = self.bootstrap()
        self.assertEqual(code, 41, err)
        self.assertEqual(self.cf.writes(), [])
        for line in expected:
            self.assertIn(line, err)
            self.assertIn(line, out["error"])
        self.assertIn("nothing was changed in Cloudflare", err)
        self.assertEqual(list((self.root / "etc/credstore.encrypted").iterdir()), [])
        self.assertFalse((self.root / "etc/legatto/publicsite/cloudflare.json").exists())
        self.assertNotIn(BOOTSTRAP_TOKEN, err + json.dumps(out))
        return err

    def test_probe_reads_every_permission_before_the_first_change(self) -> None:
        self.assertEqual(self.bootstrap()[0], 0)
        first_write = next(i for i, (m, _, _) in enumerate(self.cf.requests) if m != "GET")
        probed = {p.split("?")[0] for _, p, _ in self.cf.requests[:first_write]}
        for prefix, perm in PERMISSION_OF:
            self.assertTrue(perm is None or any(p.startswith("/client/v4" + prefix) for p in probed), prefix)
        self.assertEqual(self.cf.requests[0][1], "/client/v4/user/tokens/verify")

    def test_a_missing_permission_stops_before_any_change(self) -> None:
        for perm in TEMPLATE:
            with self.subTest(perm=perm):
                self.cf.denied = {perm}
                self.cf.requests.clear()
                err = self.assert_refused(f"missing permission {perm}", f"brak uprawnienia {perm}")
                others = [p for p in TEMPLATE if p != perm and f"missing permission {p}" in err]
                self.assertEqual(others, [])
                if perm == "Zone Read":
                    self.assertIn("DNS Edit, Workers Routes Edit: niesprawdzone bez strefy / not checked without the zone", err)

    def test_all_problems_are_listed_at_once(self) -> None:
        self.cf.denied = {"Pages Edit", "DNS Edit", "Account API Tokens Edit"}
        err = self.assert_refused("missing permission Pages Edit", "missing permission DNS Edit",
                                  "missing permission Account API Tokens Edit")
        self.assertEqual(err.count("missing permission"), 3)

    def test_inactive_token_is_refused(self) -> None:
        self.cf.token_status = "disabled"
        self.assert_refused("the token is not active (status disabled)")
        self.assertEqual([p for _, p, _ in self.cf.requests], ["/client/v4/user/tokens/verify"])

    def test_account_owned_token_is_refused(self) -> None:
        # Canary 2026-12: an account token passed everything until the Turnstile widget (403).
        self.cf.token_kind = "account"
        self.assert_refused("this is an account-owned token", "account tokens cannot manage Turnstile")

    def test_invalid_token_is_refused(self) -> None:
        code, out, err = self.bootstrap(stdin="someOtherTOKEN_abcdefghijklmnopqrstuvwxyz\n")
        self.assertEqual(code, 41, err)
        self.assertIn("the token is invalid, expired or deleted", err)
        self.assertEqual(self.cf.writes(), [])

    def test_client_ip_filter_mismatch_is_refused(self) -> None:
        self.cf.seen_ip = "2001:db8::23"
        self.assert_refused("does not match the server address Cloudflare sees (2001:db8::23)")

    def test_zone_outside_the_token_resources_is_refused(self) -> None:
        self.cf.zone_visible = False
        self.assert_refused("zone posel-kowalski.pl not visible", "not checked without the zone")

    def test_rotate_tokens_replaces_them(self) -> None:
        self.assertEqual(self.bootstrap()[0], 0)
        before = {t["id"] for t in self.cf.tokens}
        code, out, err = self.bootstrap("--rotate-tokens")
        self.assertEqual(code, 0, err)
        self.assertEqual(len(self.cf.tokens), 3)
        self.assertFalse(before & {t["id"] for t in self.cf.tokens})

    def test_token_only_from_stdin(self) -> None:
        code, out, _ = self.bootstrap(stdin="not a token\n")
        self.assertEqual(code, 2)
        self.assertEqual(self.cf.requests, [])

    def test_rejects_an_untrusted_certificate(self) -> None:
        other = self.tmp / "other"
        other.mkdir()
        (self.root / "etc/legatto/ca/cloudflare-api.pem").write_bytes(make_pki(other)[0].read_bytes())
        code, out, err = self.bootstrap()
        self.assertEqual(code, 40)
        self.assertEqual(self.cf.requests, [])
        self.assertNotIn(BOOTSTRAP_TOKEN, err + json.dumps(out))

    def test_rejects_tls_below_1_3(self) -> None:
        """PQC review 2026-12, step a4: the Cloudflare API client speaks TLS 1.3 only."""
        self.api_context.maximum_version = ssl.TLSVersion.TLSv1_2
        code, out, err = self.bootstrap()
        self.assertEqual(code, 40, err)
        self.assertEqual(self.cf.requests, [])
        self.assertNotIn(BOOTSTRAP_TOKEN, err + json.dumps(out))
