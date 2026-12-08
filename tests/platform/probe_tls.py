#!/usr/bin/env python3
"""`legatto-stack probe --surface crm|admin` for real (tests/platform/run.sh, needs docker).

Caddy offers only the hybrid group X25519MLKEM768 (contract legatto_tls_curves), which
the OpenSSL 3.0 of Ubuntu 24.04 cannot negotiate, so the probe runs its HTTPS request
in a container of the running app image. Here:
  * the "app container" is a TLS 1.3 server restricted to X25519MLKEM768 (like Caddy),
    run from the app's runtime base image (legatto-app Dockerfile NODE_RUNTIME_IMAGE)
    with the compose labels legatto-stack looks for;
  * legatto-stack itself (module constants pointed at the test files) finds that
    container's image, builds its docker run and joins the server's network namespace
    instead of the host's (the only patched setting besides paths);
  * the server records SNI, Host, path and the local address of every request.
Checked: hybrid group and TLS 1.3 negotiated, SNI/Host/path for crm (IPv4) and admin
(IPv6), the exit codes and log lines of the unchanged CLI contract, certificate trust
(Caddy's own cert file, refusal without it and for a wrong name), no running app, and
that the host interpreter's OpenSSL really cannot reach such a server.
"""

import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STACK = os.path.join(REPO, "sbin", "legatto-stack")
# legatto-app Dockerfile NODE_RUNTIME_IMAGE: the base of the app image (Node 24, OpenSSL 3.5).
NODE_IMAGE = ("gcr.io/distroless/nodejs24-debian13:nonroot"
              "@sha256:6abfcb367ebc291572c774c1592a986be2ab26a2486f73093401327495a5962a")
# Ubuntu 24.04 test image of this lane (run.sh builds it): openssl for the test PKI, host Python.
UBUNTU_IMAGE = os.environ.get("LEGATTO_PLATFORM_IMAGE", "legatto-platform-test:local")
CRM = "app.legatto-example.example"
ADMIN = "admin.app.legatto-example.example"
TAG = "legatto-probetest-%d" % os.getpid()

SERVER_JS = r"""'use strict';
const https = require('node:https');
const env = process.env;
const options = { key: env.SRV_KEY, cert: env.SRV_CERT, minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768' };
const handler = (req, res) => {
  console.log(JSON.stringify({ sni: req.socket.servername, host: req.headers.host, path: req.url,
                               ua: req.headers['user-agent'], local: req.socket.localAddress }));
  res.writeHead(req.url.includes('fail') ? 503 : 200, { 'Content-Type': 'text/plain' });
  res.end('ok');
};
for (const address of ['127.0.0.1', '::1']) https.createServer(options, handler).listen(443, address);
console.log(JSON.stringify({ ready: true }));
"""


def run(argv, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    return subprocess.run(argv, **kw)


def read(path):
    with open(path, encoding="ascii") as fh:
        return fh.read()
    kw.setdefault("text", True)
    return subprocess.run(argv, **kw)


def load_stack():
    loader = importlib.machinery.SourceFileLoader("legatto_stack_probe_test", STACK)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def make_pki(work):
    """Test CA + server certificate for both surfaces (ECDSA P-256, like Caddy's ACME cert)."""
    script = """set -e
cd /w
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=probe-test-ca \
  -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=%s -keyout srv.key -out srv.csr 2>/dev/null
printf 'subjectAltName=DNS:%s,DNS:%s\\n' >ext.cnf
openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out srv.crt 2>/dev/null
""" % (CRM, CRM, ADMIN)
    proc = run(["docker", "run", "--rm", "--platform", "linux/amd64", "--user", "%d:%d" % (os.getuid(), os.getgid()),
                "-v", work + ":/w", "--entrypoint", "sh", UBUNTU_IMAGE, "-c", script])
    if proc.returncode != 0:
        raise RuntimeError("test PKI: " + proc.stderr)


class ProbeTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp(prefix="legatto-probe-")
        make_pki(cls.work)
        with open(os.path.join(cls.work, "office.env"), "w", encoding="utf-8") as fh:
            fh.write("LEGATTO_HOST_CRM=%s\nLEGATTO_HOST_ADMIN=%s\nLEGATTO_TS_IP4=127.0.0.1\nLEGATTO_TS_IP6=::1\n"
                     % (CRM, ADMIN))
        with open(os.path.join(cls.work, "office-wrong-name.env"), "w", encoding="utf-8") as fh:
            fh.write("LEGATTO_HOST_CRM=other.legatto-example.example\nLEGATTO_HOST_ADMIN=%s\n"
                     "LEGATTO_TS_IP4=127.0.0.1\nLEGATTO_TS_IP6=::1\n" % ADMIN)
        pem = lambda name: read(os.path.join(cls.work, name))  # noqa: E731
        cls.server = TAG + "-app"
        proc = run(["docker", "run", "-d", "--name", cls.server, "--network", "none",
                    "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", "--sysctl", "net.ipv6.conf.lo.disable_ipv6=0",
                    "--label", "com.docker.compose.project=" + TAG, "--label", "com.docker.compose.service=app",
                    "-e", "SRV_KEY=" + pem("srv.key"), "-e", "SRV_CERT=" + pem("srv.crt"),
                    "--entrypoint", "/nodejs/bin/node", NODE_IMAGE, "-e", SERVER_JS])
        if proc.returncode != 0:
            raise RuntimeError("server container: " + proc.stderr)
        for _ in range(100):
            if '"ready":true' in run(["docker", "logs", cls.server]).stdout:
                break
            time.sleep(0.1)
        else:
            raise RuntimeError("server did not start: " + run(["docker", "logs", cls.server]).stderr)
        cls.stack = load_stack()
        cls.stack.PROJECT = TAG
        cls.stack.PROBE_NETWORK = "container:" + cls.server
        cls.stack.OFFICE_ENV = os.path.join(cls.work, "office.env")
        cls.stack.CADDY_CERT = os.path.join(cls.work, "ca.crt")

    @classmethod
    def tearDownClass(cls):
        run(["docker", "rm", "-f", cls.server])
        shutil.rmtree(cls.work, ignore_errors=True)

    def setUp(self):
        self.seen = len(self.requests())

    def requests(self):
        lines = run(["docker", "logs", self.server]).stdout.splitlines()
        return [r for r in (json.loads(line) for line in lines if line.startswith("{")) if "ready" not in r]

    def new_requests(self):
        return self.requests()[self.seen:]

    def probe(self, *args, **patch):
        saved = {k: getattr(self.stack, k) for k in patch}
        for key, value in patch.items():
            setattr(self.stack, key, value)
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                code = self.stack.main(["probe"] + list(args))
        finally:
            for key, value in saved.items():
                setattr(self.stack, key, value)
        return code, err.getvalue()

    def test_crm_over_hybrid_tls(self):
        code, err = self.probe("--surface", "crm", "/healthz")
        self.assertEqual((code, err.strip()), (0, "legatto-stack: probe crm /healthz: HTTP 200"))
        self.assertEqual(self.new_requests(), [{"sni": CRM, "host": CRM, "path": "/healthz", "ua": "legatto-probe",
                                                "local": "127.0.0.1"}])

    def test_admin_over_ipv6(self):
        code, err = self.probe("--surface", "admin", "/console/logowanie")
        self.assertEqual((code, err.strip()), (0, "legatto-stack: probe admin /console/logowanie: HTTP 200"))
        self.assertEqual(self.new_requests(), [{"sni": ADMIN, "host": ADMIN, "path": "/console/logowanie",
                                                "ua": "legatto-probe", "local": "::1"}])

    def test_the_container_negotiates_the_hybrid_group(self):
        image = self.stack.app_image()
        self.assertEqual(image, run(["docker", "inspect", "--format", "{{.Image}}", self.server]).stdout.strip())
        argv = self.stack.probe_argv(image, CRM, "127.0.0.1", "/", read(self.stack.CADDY_CERT))
        result = json.loads(run(argv).stdout.strip().splitlines()[-1])
        self.assertEqual(result, {"status": 200, "protocol": "TLSv1.3", "group": "X25519MLKEM768"})

    def test_non_2xx_is_43(self):
        code, err = self.probe("--surface", "crm", "/fail")
        self.assertEqual((code, err.strip()), (43, "legatto-stack: probe crm /fail: HTTP 503"))

    def test_certificate_must_be_trusted(self):
        code, err = self.probe("--surface", "crm", "/healthz", CADDY_CERT=os.path.join(self.work, "missing.crt"))
        self.assertEqual(code, 43)
        self.assertRegex(err.strip(), r"^legatto-stack: probe crm /healthz: [A-Z_]+$")
        self.assertNotIn("HTTP", err)
        self.assertEqual(self.new_requests(), [])

    def test_certificate_must_match_the_host_name(self):
        code, err = self.probe("--surface", "crm", "/healthz", OFFICE_ENV=os.path.join(self.work, "office-wrong-name.env"))
        self.assertEqual((code, err.strip()), (43, "legatto-stack: probe crm /healthz: ERR_TLS_CERT_ALTNAME_INVALID"))

    def test_no_running_app_container(self):
        code, err = self.probe("--surface", "crm", "/healthz", PROJECT=TAG + "-none")
        self.assertEqual((code, err.strip()), (43, "legatto-stack: probe crm /healthz: app container not running"))

    def test_host_openssl_cannot_reach_a_hybrid_only_server(self):
        """Why the probe left the host: Ubuntu 24.04 Python/OpenSSL 3.0 gets a handshake failure."""
        client = ("import socket, ssl\n"
                  "ctx = ssl.create_default_context(cafile='/w/ca.crt')\n"
                  "s = socket.create_connection(('127.0.0.1', 443), 5)\n"
                  "try:\n"
                  "    ctx.wrap_socket(s, server_hostname=%r)\n"
                  "    print('connected')\n"
                  "except ssl.SSLError as exc:\n"
                  "    print(ssl.OPENSSL_VERSION, '|', exc.reason)\n") % CRM
        proc = run(["docker", "run", "--rm", "--platform", "linux/amd64", "--network", "container:" + self.server,
                    "-v", self.work + ":/w:ro", "--entrypoint", "python3", UBUNTU_IMAGE, "-c", client])
        self.assertRegex(proc.stdout.strip(), r"^OpenSSL 3\.0\.\d+ .*\| (SSLV3_ALERT_HANDSHAKE_FAILURE|.*HANDSHAKE.*)$",
                         proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
