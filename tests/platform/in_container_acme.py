#!/usr/bin/python3
"""legatto-acme against a hostile lego state directory and the certificate key type (run by
tests/platform/run.sh in the test image as root, linux/amd64, in its own container).

/var/lib/legatto-acme belongs to the unprivileged legatto-acme account that runs lego, while
`install` runs as root: whatever root validates there must be exactly what it installs.
"""

import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import unittest

from in_container import CRM, SBIN, ensure_group, run

ACME = SBIN + "/legatto-acme"
LEGO_DIR = "/var/lib/legatto-acme/certificates"
NAMES = [CRM, "*." + CRM]


def load_acme():
    """sbin/legatto-acme as a module, so a test can act between its steps."""
    loader = importlib.machinery.SourceFileLoader("legatto_acme", ACME)
    spec = importlib.util.spec_from_loader("legatto_acme", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def make_ca(directory):
    os.makedirs(directory, exist_ok=True)
    key, crt = directory + "/ca.key", directory + "/ca.crt"
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "30",
            "-subj", "/CN=Legatto Test CA", "-keyout", key, "-out", crt)
    return crt, key


def make_leaf(directory, ca):
    """A CA-signed P-384 certificate for NAMES, as lego now requests; returns (crt, key)."""
    os.makedirs(directory, exist_ok=True)
    key, csr, crt, ext = (directory + "/leaf." + s for s in ("key", "csr", "crt", "cnf"))
    with open(ext, "w") as fh:
        fh.write("subjectAltName=" + ",".join("DNS:" + n for n in NAMES) + "\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-subj", "/CN=" + CRM,
            "-keyout", key, "-out", csr)
    openssl("x509", "-req", "-in", csr, "-CA", ca[0], "-CAkey", ca[1], "-CAcreateserial", "-days", "90",
            "-extfile", ext, "-out", crt)
    return crt, key


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


class AcmeInstallFromUntrustedState(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_group("caddy")
        os.makedirs("/etc/caddy/certs", exist_ok=True)
        os.environ["LEGATTO_ACME_DOMAINS"] = ",".join(NAMES)
        cls.ca = make_ca("/tmp/acme-hostile-ca")
        cls.marker = "/root/acme-marker"  # stands for any root-only file
        with open(cls.marker, "w") as fh:
            fh.write("root-only marker\n")
        os.chmod(cls.marker, 0o600)

    def setUp(self):
        # A valid installed certificate, and a renewed one waiting in the lego directory.
        shutil.rmtree(LEGO_DIR, ignore_errors=True)
        os.makedirs(LEGO_DIR)
        old_crt, old_key = make_leaf("/tmp/acme-hostile-old", self.ca)
        shutil.copy(old_crt, "/etc/caddy/certs/app.crt")
        shutil.copy(old_key, "/etc/caddy/certs/app.key")
        self.installed = (read("/etc/caddy/certs/app.crt"), read("/etc/caddy/certs/app.key"))
        self.crt, self.key = make_leaf("/tmp/acme-hostile-new", self.ca)
        shutil.copy(self.crt, LEGO_DIR + "/app.crt")
        shutil.copy(self.key, LEGO_DIR + "/app.key")

    def assert_installed_unchanged(self):
        self.assertEqual((read("/etc/caddy/certs/app.crt"), read("/etc/caddy/certs/app.key")), self.installed)

    def test_symlinked_key_is_refused(self):
        # Even a link to the matching key: root must not follow links out of the lego directory.
        os.unlink(LEGO_DIR + "/app.key")
        os.symlink(self.key, LEGO_DIR + "/app.key")
        proc = run([ACME, "install"])
        self.assertEqual(proc.returncode, 21, proc.stderr)
        self.assert_installed_unchanged()

    def test_fifo_and_oversized_files_are_refused(self):
        os.unlink(LEGO_DIR + "/app.key")
        os.mkfifo(LEGO_DIR + "/app.key")
        proc = run([ACME, "install"], timeout=30)
        self.assertEqual(proc.returncode, 21, proc.stderr)
        os.unlink(LEGO_DIR + "/app.key")
        shutil.copy(self.key, LEGO_DIR + "/app.key")
        with open(LEGO_DIR + "/app.crt", "ab") as fh:
            fh.write(b"\n" * (256 * 1024))
        proc = run([ACME, "install"], timeout=30)
        self.assertEqual(proc.returncode, 21, proc.stderr)
        self.assert_installed_unchanged()

    def test_swap_after_validation_does_not_reach_caddy(self):
        acme = load_acme()
        cert_info = acme.cert_info

        def swap_then_cert_info(*args, **kwargs):
            # cert_info is the last check before the copy: swap the key for a link to a root-only file.
            info = cert_info(*args, **kwargs)
            if os.path.lexists(LEGO_DIR + "/app.key") and not os.path.islink(LEGO_DIR + "/app.key"):
                os.unlink(LEGO_DIR + "/app.key")
                os.symlink(self.marker, LEGO_DIR + "/app.key")
            return info

        acme.cert_info = swap_then_cert_info
        self.assertEqual(acme.main(["install"]), 0)
        self.assertTrue(os.path.islink(LEGO_DIR + "/app.key"), "the hook did not run")
        self.assertEqual(read("/etc/caddy/certs/app.key"), read(self.key))
        self.assertEqual(read("/etc/caddy/certs/app.crt"), read(self.crt))
        st = os.stat("/etc/caddy/certs/app.key")
        self.assertEqual((st.st_uid, st.st_mode & 0o777), (0, 0o640))


class AcmeRenewKeyType(unittest.TestCase):
    def test_lego_requests_a_p384_key(self):
        lego_dir = "/opt/legatto/bin/current"
        os.makedirs(lego_dir, exist_ok=True)
        with open(lego_dir + "/lego", "w") as fh:
            fh.write('#!/bin/sh\nprintf "%s\\n" "$@" > /tmp/lego-argv\n')
        os.chmod(lego_dir + "/lego", 0o755)
        os.makedirs("/tmp/acme-creds", exist_ok=True)
        with open("/tmp/acme-creds/legatto-cf-dns-token", "w") as fh:
            fh.write("cf-token-value\n")
        env = dict(os.environ, LEGATTO_ACME_DOMAINS=",".join(NAMES), LEGATTO_ACME_EMAIL="ops@example.invalid",
                   LEGATTO_ACME_SERVER="https://acme.invalid/directory", CREDENTIALS_DIRECTORY="/tmp/acme-creds")
        proc = run([ACME, "renew"], env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        argv = read("/tmp/lego-argv").decode().splitlines()
        self.assertEqual(argv[argv.index("--key-type") + 1], "EC384")
        self.assertNotIn("cf-token-value", argv)


if __name__ == "__main__":
    unittest.main(verbosity=2, warnings="ignore")
