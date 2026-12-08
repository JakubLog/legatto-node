"""legatto_age — the one binding of the ops host tools to age (legatto-lockdown, legatto-export,
legatto-recovery-pack).

Installed by the base role to /opt/legatto/lib/age/legatto_age.py, next to the
pinned age binaries (contract legatto_paths.age / legatto_paths.age_keygen,
versions.yml legatto_host_binaries.age); the tools import it from
<their dir>/../lib/age. Python 3.9+ standard library only.

One place for:
- the binaries: absolute contract paths, never PATH (Ubuntu's apt `age` 1.1 has
  no post-quantum recipients), and the minimum version 1.3.0 (age1pq1…);
- the key formats: recipients and identities are ML-KEM-768 + X25519 hybrids
  only (`age-keygen -pq`); plain X25519 (age1…) and plugin keys are refused,
  so data the black box seals today stays confidential against a future
  quantum computer (harvest now, decrypt later);
- the passphrase runner: `age -p` and `age -d` read a passphrase only from a
  terminal, so age gets a private pseudo-terminal whose prompts a thread
  answers; the passphrase never appears in argv, environment or a file.
  Passphrase encryption (scrypt + ChaCha20-Poly1305) is symmetric and needs
  no post-quantum change.

Errors raise AgeError; the tools map it to their own exit codes.
"""

from __future__ import annotations

import fcntl
import os
import re
import select
import subprocess
import tempfile
import termios
import threading

ROOT = os.environ.get("LEGATTO_ROOT", "")  # test hook of the tools; empty on servers

AGE = "/opt/legatto/sbin/age"                              # contract: legatto_paths.age
AGE_KEYGEN = "/opt/legatto/sbin/age-keygen"                # contract: legatto_paths.age_keygen
MIN_VERSION = (1, 3, 0)  # first release with ML-KEM-768 + X25519 recipients (age1pq1…)
MAGIC = b"age-encryption.org/v1\n"
# Bech32 of the 1216-byte X-Wing public key / the 32-byte seed (age-keygen -pq).
RECIPIENT_RE = re.compile(r"^age1pq1[02-9ac-hj-np-z]{1952}$")
IDENTITY_RE = re.compile(r"^AGE-SECRET-KEY-PQ-1[02-9AC-HJ-NP-Z]{58}$")
VERSION_RE = re.compile(r"^v?([0-9]+)\.([0-9]+)\.([0-9]+)$")
# Environment of every age child: no plugin directory on PATH, fixed locale.
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TERM": "dumb"}
MAX_KEY_FILE = 64 * 1024

_checked: dict[str, str] = {}


class AgeError(Exception):
    """age is missing, too old or failed in a way the caller cannot recover from."""


def binary(name: str) -> str:
    """Absolute path of AGE or AGE_KEYGEN (under LEGATTO_ROOT in tests)."""
    return ROOT + name


def _check(name: str) -> str:
    exe = binary(name)
    if exe in _checked:
        return _checked[exe]
    try:
        proc = subprocess.run([exe, "--version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=30,
                              check=False, env=CHILD_ENV)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AgeError(f"{exe} is not usable ({type(exc).__name__})") from None
    text = proc.stdout.decode("ascii", "replace").strip()
    m = VERSION_RE.match(text)
    if proc.returncode != 0 or m is None:
        raise AgeError(f"{exe} --version answered {text[:40]!r} (exit {proc.returncode})")
    if tuple(int(x) for x in m.groups()) < MIN_VERSION:
        raise AgeError(f"{exe} is {text}; post-quantum recipients need age >= "
                       + ".".join(map(str, MIN_VERSION)))
    _checked[exe] = text
    return text


def require() -> str:
    """Check the age binary (present, version >= MIN_VERSION); returns its version string."""
    return _check(AGE)


def require_keygen() -> str:
    """Check the age-keygen binary like require()."""
    return _check(AGE_KEYGEN)


def popen(args: list[str], **kwargs) -> subprocess.Popen:
    """Start the checked age binary with `args` (subprocess.Popen keyword arguments as given)."""
    require()
    kwargs.setdefault("env", CHILD_ENV)
    try:
        return subprocess.Popen([binary(AGE), *args], **kwargs)
    except OSError as exc:
        raise AgeError(f"{binary(AGE)}: {exc}") from None


def keygen() -> tuple[bytes, str]:
    """A new post-quantum identity: (identity file bytes, its age1pq1… recipient)."""
    require_keygen()
    try:
        proc = subprocess.run([binary(AGE_KEYGEN), "-pq"], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=30, check=False, env=CHILD_ENV)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AgeError(f"age-keygen -pq: {type(exc).__name__}") from None
    m = re.search(rb"^# public key: (age1pq1[02-9ac-hj-np-z]{1952})$", proc.stdout, re.M)
    if proc.returncode != 0 or m is None:
        raise AgeError(f"age-keygen -pq failed (exit {proc.returncode})")
    identities(proc.stdout)
    return proc.stdout, m.group(1).decode("ascii")


def _key_lines(data: bytes) -> list[str]:
    if len(data) > MAX_KEY_FILE:
        raise AgeError("key file larger than 64 KiB")
    try:
        lines = [line.strip() for line in data.decode("utf-8").splitlines()]
    except UnicodeDecodeError:
        raise AgeError("key file is not UTF-8 text") from None
    return [line for line in lines if line and not line.startswith("#")]


def recipients(data: bytes) -> list[str]:
    """Recipients of an `age -R` file ('#' comments and blank lines allowed): age1pq1… only, at least one."""
    keys = _key_lines(data)
    if not keys:
        raise AgeError("no recipient")
    bad = [key[:12] for key in keys if not RECIPIENT_RE.match(key)]
    if bad:
        raise AgeError(f"not a post-quantum age recipient (age1pq1…): {', '.join(bad)}…")
    return keys


def identities(data: bytes) -> list[str]:
    """Identities of an `age -i` file: AGE-SECRET-KEY-PQ-1… only (no X25519, no plugins), at least one."""
    keys = _key_lines(data)
    if not keys or not all(IDENTITY_RE.match(key) for key in keys):
        raise AgeError("identity must hold AGE-SECRET-KEY-PQ-1… lines only (age-keygen -pq; no plugins)")
    return keys


def recipients_usable(recipients_file: str) -> None:
    """Raise AgeError unless `recipients_file` holds valid post-quantum recipients that age encrypts to.

    The format check runs first; then age encrypts an empty input to the file,
    which also rejects a recipient with a broken checksum.
    """
    try:
        with open(recipients_file, "rb") as fh:
            data = fh.read(MAX_KEY_FILE + 1)
    except OSError as exc:
        raise AgeError(f"{recipients_file}: {exc.strerror}") from None
    recipients(data)
    proc = popen(["-R", recipients_file], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                 stderr=subprocess.PIPE)
    try:
        out, err = proc.communicate(timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise AgeError("age -R test encryption timed out") from None
    if proc.returncode != 0 or not out.startswith(MAGIC):
        raise AgeError(f"age -R refuses {recipients_file}: {err.decode('utf-8', 'replace').strip()[-200:]}")


# --- passphrase ------------------------------------------------------------------------------

class Passphrase:
    """age with a passphrase typed into a private pseudo-terminal.

    The child gets a new session with the pty slave as controlling terminal
    (/dev/tty); a thread answers up to `prompts` passphrase prompts while the
    caller streams stdin/stdout (`self.proc`). age's own messages go to a
    temporary file (`stderr()`).
    """

    def __init__(self, args: list[str], passphrase: str, prompts: int, stdin, stdout):
        require()
        master, slave = os.openpty()

        def make_tty() -> None:
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        self.err = tempfile.TemporaryFile()
        try:
            self.proc = subprocess.Popen([binary(AGE), *args], stdin=stdin, stdout=stdout, stderr=self.err,
                                         start_new_session=True, preexec_fn=make_tty, pass_fds=(slave,),
                                         env=CHILD_ENV)
        except OSError as exc:
            os.close(master)
            os.close(slave)
            self.err.close()
            raise AgeError(f"{binary(AGE)}: {exc}") from None
        os.close(slave)
        self.master: int | None = master
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._answer, args=(passphrase.encode("utf-8") + b"\n", prompts),
                                       daemon=True)
        self.thread.start()

    def _answer(self, line: bytes, prompts: int) -> None:
        pending = b""
        sent = 0
        master = self.master
        assert master is not None
        while not self.stop.is_set():
            try:
                readable, _, _ = select.select([master], [], [], 0.5)
                if not readable:
                    continue
                chunk = os.read(master, 4096)
            except (OSError, ValueError):
                return
            if not chunk:
                return
            pending = (pending + chunk)[-4096:]
            if b"passphrase" in pending.lower() and sent < prompts:
                os.write(master, line)
                sent += 1
                pending = b""

    def finish(self, timeout: float) -> int:
        """Wait for age (killed after `timeout` seconds), release the pty; returns the exit code."""
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            rc = self.proc.wait()
        self.close()
        return rc

    def stderr(self) -> str:
        if self.err.closed:
            return ""
        self.err.seek(0)
        return self.err.read(64 * 1024).decode("utf-8", "replace").strip()

    def close(self) -> None:
        if self.master is None:
            return
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.stop.set()
        self.thread.join(timeout=5)
        os.close(self.master)
        self.master = None
        for stream in (self.proc.stdin, self.proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        self.err.close()


def run_passphrase(args: list[str], passphrase: str, data: bytes, prompts: int,
                   timeout: float = 120) -> tuple[int, bytes]:
    """age `args` on `data` in memory with the passphrase; returns (exit code, stdout)."""
    run = Passphrase(args, passphrase, prompts, subprocess.PIPE, subprocess.PIPE)
    try:
        try:
            out, _ = run.proc.communicate(data, timeout=timeout)
        except subprocess.TimeoutExpired:
            run.proc.kill()
            out, _ = run.proc.communicate()
        return run.finish(timeout=10), out
    finally:
        run.close()
