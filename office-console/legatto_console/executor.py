"""legatto-console-exec: root executor of office-console requests (CONTRACT §4.3, §4.6).

The panel runs unprivileged and can only drop request files into
requests/incoming/. This program (root, started by legatto-console-exec.path)
moves each file to processing/, validates it, checks the TOTP code of the
console user with anti-replay, runs the matching host tool, writes
results/<id>.json, appends `console.request` to the audit log and archives the
request without its `auth` field.

Subcommands: process [--once], prune, snapshot, setup-code [--json],
emergency-credentials --json, recovery-reset. Exit codes: 0 OK, 1 unexpected error, 2 bad
arguments, 3 lock busy, 4 precondition (not root, wrong spool layout),
50 at least one request rejected.
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import grp
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import contract, crypto, people, store, validate
from .validate import Invalid

EXIT_OK, EXIT_ERR, EXIT_ARGS, EXIT_LOCK, EXIT_PRECOND, EXIT_REJECTED = 0, 1, 2, 3, 4, 50

TOTP_FAIL_LIMIT = 5  # failed TOTP codes per user ...
TOTP_FAIL_WINDOW = 900  # ... within 15 minutes lock the user's requests until the window passes
SETUP_FAIL_LIMIT = 5  # wrong setup codes before the code is destroyed
TMP_GRACE_SECONDS = 5  # a `.json.tmp` older than this is abandoned (the panel renames within milliseconds)
LOCK_WAIT_SECONDS = 10
TOOL_TIMEOUT = 180
LONG_TOOL_TIMEOUT = 1800  # update rollback and recovery pack
TOOL_ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8"}
ARCHIVE_REDACT = ("scrypt",)  # params never kept in the archive
FEATURES_FILE_VERSION = 2  # features.json format (CONTRACT §4.6, legatto-egress migrate-features)
CRM_SNAPSHOT_SECONDS = 300  # the maintenance timer asks the CRM for its accounts at most this often


class Rejected(Exception):
    """Ends processing of one request with status `rejected` (or `error`)."""

    def __init__(self, code: str, message: str, status: str = "rejected", data: dict | None = None):
        super().__init__(message)
        self.code = code
        self.status = status
        self.data = data or {}


class Fatal(Exception):
    def __init__(self, message: str, code: int):
        super().__init__(message)
        self.code = code


@dataclass
class Outcome:
    status: str
    code: str
    message: str
    data: dict = field(default_factory=dict)
    sensitive: bool = False
    audit_event: str | None = None  # extra audit event besides console.request
    audit_params: dict = field(default_factory=dict)


@dataclass
class Context:
    rid: str
    rtype: str
    params: dict
    user: str
    ip: str
    node: str | None
    tags: list
    auth: dict
    node_id: str | None = None  # Headscale id of the requesting device (tailscale whois Node.ID)

    @property
    def actor(self) -> dict:
        actor = {"kind": "office-admin", "id": self.user, "ip": self.ip}
        if self.node:
            actor["node"] = self.node
        return actor

    @property
    def actor_json(self) -> str:
        return json.dumps(self.actor, sort_keys=True, ensure_ascii=False)


def log(message: str) -> None:
    """Human-readable diagnostics for journald. Never pass secrets here."""
    print(f"legatto-console-exec: {message}", file=sys.stderr, flush=True)


# --- Spool layout (CONTRACT §4.3) ------------------------------------------------------
@dataclass(frozen=True)
class DirSpec:
    path: str
    mode: int
    group: str | None  # None = root


SPOOL_LAYOUT = (
    DirSpec(contract.REQUESTS, 0o750, contract.CONSOLE_GROUP),
    DirSpec(contract.REQUESTS_INCOMING, 0o730, contract.CONSOLE_GROUP),
    DirSpec(contract.REQUESTS_PROCESSING, 0o700, None),
    DirSpec(contract.REQUESTS_RESULTS, 0o750, contract.CONSOLE_GROUP),
    DirSpec(contract.REQUESTS_ARCHIVE, 0o700, None),
    DirSpec(contract.CONSOLE_STATE, 0o750, contract.CONSOLE_GROUP),
    DirSpec(contract.CONSOLE_AUTH, 0o700, None),
    DirSpec(contract.CONSOLE_TOTP_SEEDS, 0o700, None),
)


def layout_problems() -> list[str]:
    problems = []
    for spec in SPOOL_LAYOUT:
        location = contract.path(spec.path)
        try:
            st = os.lstat(location)
        except FileNotFoundError:
            problems.append(f"{spec.path}: missing")
            continue
        if not stat.S_ISDIR(st.st_mode):
            problems.append(f"{spec.path}: not a directory")
            continue
        expected_gid = 0 if spec.group is None else _gid(spec.group)
        if st.st_uid != 0 or st.st_gid != expected_gid or stat.S_IMODE(st.st_mode) != spec.mode:
            problems.append(f"{spec.path}: expected {spec.mode:04o} root:{spec.group or 'root'}, found "
                            f"{stat.S_IMODE(st.st_mode):04o} {st.st_uid}:{st.st_gid}")
    return problems


def _gid(group: str) -> int:
    try:
        return grp.getgrnam(group).gr_gid
    except KeyError as exc:
        raise Fatal(f"group {group} does not exist", EXIT_PRECOND) from exc


def _uid(user: str) -> int:
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError as exc:
        raise Fatal(f"user {user} does not exist", EXIT_PRECOND) from exc


class FileLock:
    def __init__(self, location: str):
        self.location = location
        self.fd = -1

    def __enter__(self) -> "FileLock":
        os.makedirs(os.path.dirname(self.location), exist_ok=True)
        self.fd = os.open(self.location, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        deadline = time.monotonic() + LOCK_WAIT_SECONDS
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if time.monotonic() > deadline:
                    os.close(self.fd)
                    raise Fatal("another legatto-console-exec holds the lock", EXIT_LOCK) from None
                time.sleep(0.2)

    def __exit__(self, *exc: object) -> None:
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        os.close(self.fd)


# `process` holds the lock while recovery.generate runs legatto-recovery-pack, which calls
# `emergency-credentials` back: that call must not wait for the lock its own ancestor holds
# (it timed out with exit 3 and no pack could be generated). The parent names itself here.
LOCK_HOLDER_ENV = "LEGATTO_CONSOLE_EXEC_LOCK_PID"


def _parent_pid(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as fh:
            return int(fh.read().rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return 0


def lock_held_by_ancestor() -> bool:
    """True when LOCK_HOLDER_ENV names a process this one descends from."""
    holder = os.environ.get(LOCK_HOLDER_ENV, "")
    if not holder.isdigit():
        return False
    pid = os.getppid()
    for _ in range(32):
        if pid <= 1:
            return False
        if pid == int(holder):
            return True
        pid = _parent_pid(pid)
    return False


# --- Executor ----------------------------------------------------------------------------
class Executor:
    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self.console_uid = _uid(contract.CONSOLE_USER)
        self.console_gid = _gid(contract.CONSOLE_GROUP)
        self.env = store.office_env()
        self.issuer = "Legatto " + (self.env.get("LEGATTO_SLUG") or "biuro")
        self.handlers: dict[str, Callable[[Context], Outcome]] = {
            "breakglass.enable": self.h_breakglass_enable,
            "breakglass.disable": self.h_breakglass_disable,
            "update.approve": self.h_update_approve,
            "update.reject": self.h_update_reject,
            "update.rollback": self.h_update_rollback,
            "update.autosecurity": self.h_update_autosecurity,
            "device.revoke": self.h_device_revoke,
            "features.set": self.h_features_set,
            "recovery.generate": self.h_recovery_generate,
            "console.user.reset_totp": self.h_user_reset_totp,
            "console.user.password": self.h_user_password,
            "console.login": self.h_login,
            "contacts.set": self.h_contacts_set,
            "console.setup": self.h_setup,
            "console.onboarding": self.h_onboarding,
            "recovery.confirm": self.h_recovery_confirm,
            "lockdown.enable": self.h_lockdown_enable,
            "lockdown.disable": self.h_lockdown_disable,
            "lockdown.blackbox": self.h_lockdown_blackbox,
            "export.start": self.h_export_start,
            "person.add": self.h_person_add,
            "person.import": self.h_person_import,
            "person.crm_create": self.h_person_crm_create,
            "person.crm_link": self.h_person_crm_link,
            "person.crm_reset_mfa": self.h_person_crm_reset_mfa,
            "person.role.set": self.h_person_role_set,
            "person.device.key": self.h_person_device_key,
            "person.device.approve": self.h_person_device_approve,
            "person.device.assign": self.h_person_device_assign,
            "person.revoke": self.h_person_revoke,
            "person.resume": self.h_person_resume,
        }
        missing = set(contract.REQUEST_TYPES) ^ set(self.handlers)
        if missing:
            raise Fatal(f"handler table differs from the contract: {sorted(missing)}", EXIT_ERR)

    # --- helpers -----------------------------------------------------------------------
    def p(self, location: str) -> str:
        return contract.path(location)

    def now_utc(self) -> str:
        return validate.format_utc(self.clock())

    def local_time(self, utc_value: str | None) -> str:
        return validate.local_display(utc_value, self.env.get("LEGATTO_TZ") or contract.TIMEZONE)

    def write_console_file(self, location: str, obj: Any) -> None:
        store.atomic_write(location, store.dump_json(obj), mode=0o640, uid=0, gid=self.console_gid)

    def write_root_file(self, location: str, data: bytes, mode: int = 0o600) -> None:
        store.atomic_write(location, data, mode=mode, uid=0, gid=0)

    def run_tool(self, name: str, args: list[str], timeout: int = TOOL_TIMEOUT,
                 holds_lock: bool = False) -> tuple[int, Any, str]:
        """Run a host tool; returns (exit code, parsed JSON stdout or None, stderr tail).
        holds_lock: the tool calls legatto-console-exec back while this process holds the lock."""
        executable = name if name.startswith("/") else contract.tool(name)
        if not os.access(executable, os.X_OK):
            raise Rejected("tool_missing", f"Narzędzie {os.path.basename(executable)} nie jest zainstalowane na serwerze.",
                           status="error")
        env = {**TOOL_ENV, LOCK_HOLDER_ENV: str(os.getpid())} if holds_lock else TOOL_ENV
        try:
            proc = subprocess.run([executable, *args], capture_output=True, timeout=timeout, env=env,
                                  stdin=subprocess.DEVNULL, check=False)
        except subprocess.TimeoutExpired:
            log(f"{os.path.basename(executable)} {args[:1]} timed out after {timeout}s")
            raise Rejected("timeout", "Operacja trwała zbyt długo i została przerwana. Sprawdź status za chwilę.",
                           status="error") from None
        stderr = proc.stderr.decode("utf-8", "replace")[-2000:]
        if stderr.strip():
            log(f"{os.path.basename(executable)} {args[:1]} rc={proc.returncode}: {stderr.strip()[-500:]}")
        parsed = None
        text = proc.stdout.decode("utf-8", "replace").strip()
        if text:
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
        return proc.returncode, parsed, stderr

    @staticmethod
    def tool_message(out: Any, default: str) -> str:
        if isinstance(out, dict) and isinstance(out.get("message"), str) and out["message"].strip():
            return out["message"].strip()[:500]
        return default

    def generic_failure(self, rc: int, out: Any, what: str) -> Outcome:
        if rc == 2:
            return Outcome("rejected", "bad_args", self.tool_message(out, f"{what}: narzędzie odrzuciło parametry."))
        if rc == 3:
            return Outcome("error", "busy", f"{what}: trwa inna operacja na serwerze. Spróbuj ponownie za minutę.")
        if rc == 4:
            return Outcome("error", "precondition",
                           self.tool_message(out, f"{what}: niespełniony warunek wstępny na serwerze. Zgłoś to dostawcy."))
        return Outcome("error", "tool_failed", self.tool_message(out, f"{what}: operacja nie powiodła się (kod {rc}). "
                                                                       "Zgłoś to dostawcy."))

    def audit(self, event: str, actor: dict, params: dict, node: str | None = None) -> int | None:
        args = ["append", "--cat", contract.AUDIT_CATEGORY, "--event", event,
                "--actor", json.dumps(actor, sort_keys=True, ensure_ascii=False),
                "--params", json.dumps(params, sort_keys=True, ensure_ascii=False)]
        if node:
            args += ["--node", node]
        for attempt in range(3):
            try:
                rc, out, _ = self.run_tool(contract.CLI_AUDIT, args, timeout=30)
            except Rejected as exc:
                log(f"audit {event} failed: {exc.code}")
                return None
            if rc == 0 and isinstance(out, dict) and isinstance(out.get("seq"), int):
                return out["seq"]
            if rc != 3:
                log(f"audit {event} failed with exit code {rc}")
                return None
            time.sleep(1 + attempt)
        log(f"audit {event} failed: lock busy")
        return None

    def whois(self, ip: str) -> tuple[str | None, list, str | None]:
        tailscale = self.p(contract.TAILSCALE)
        try:
            proc = subprocess.run([tailscale, "whois", "--json", ip], capture_output=True, timeout=10, env=TOOL_ENV,
                                  stdin=subprocess.DEVNULL, check=False)
            doc = json.loads(proc.stdout.decode("utf-8")) if proc.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired, ValueError):
            doc = None
        node = doc.get("Node") if isinstance(doc, dict) else None
        if not isinstance(node, dict):
            return None, [], None
        name = node.get("ComputedName") or (node.get("Name") or "").rstrip(".")
        name = name if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,255}", name or "") else None
        tags = [t for t in node.get("Tags") or [] if isinstance(t, str)]
        node_id = node.get("ID")
        node_id = str(node_id) if isinstance(node_id, int) and not isinstance(node_id, bool) and node_id > 0 else None
        return name, tags, node_id

    # --- users and TOTP ----------------------------------------------------------------
    def users_doc(self) -> dict:
        doc = store.read_json(self.p(contract.CONSOLE_USERS))
        if not isinstance(doc, dict) or not isinstance(doc.get("users"), dict):
            doc = {"v": 1, "users": {}}
        return doc

    def save_users(self, doc: dict) -> None:
        doc["v"] = 1
        doc["updated_at"] = self.now_utc()
        self.write_console_file(self.p(contract.CONSOLE_USERS), doc)

    def seed_path(self, login: str) -> str:
        return os.path.join(self.p(contract.CONSOLE_TOTP_SEEDS), login)

    def auth_path(self, login: str, suffix: str) -> str:
        return os.path.join(self.p(contract.CONSOLE_AUTH), f"{login}.{suffix}")

    def new_seed(self, login: str) -> str:
        secret = crypto.new_totp_secret()
        self.write_root_file(self.seed_path(login), (secret + "\n").encode("ascii"), mode=0o400)
        return secret

    def read_seed(self, login: str) -> bytes | None:
        try:
            with open(self.seed_path(login), encoding="ascii") as handle:
                return crypto.decode_totp_secret(handle.read())
        except (OSError, ValueError):
            return None

    def remove_user_files(self, login: str) -> None:
        for location in (self.seed_path(login), self.auth_path(login, "step"), self.auth_path(login, "fail")):
            try:
                os.unlink(location)
            except FileNotFoundError:
                pass

    def check_totp(self, login: str, code: str) -> None:
        """Verify `code` for `login` with anti-replay; raises Rejected."""
        now = self.clock()
        fail_path = self.auth_path(login, "fail")
        failures = store.read_json(fail_path)
        failures = [t for t in failures if isinstance(t, (int, float)) and now - t < TOTP_FAIL_WINDOW] \
            if isinstance(failures, list) else []
        if len(failures) >= TOTP_FAIL_LIMIT:
            raise Rejected("totp_locked", "Zbyt wiele błędnych kodów TOTP. Odczekaj 15 minut.")
        seed = self.read_seed(login)
        if seed is None:
            raise Rejected("no_totp_seed", "Konto nie ma skonfigurowanego TOTP. Poproś innego administratora o reset.")
        step = crypto.totp_match(seed, code, now)
        if step is None:
            failures.append(now)
            self.write_root_file(fail_path, json.dumps(failures).encode())
            raise Rejected("bad_totp", "Kod TOTP jest nieprawidłowy.")
        step_path = self.auth_path(login, "step")
        last = -1
        try:
            with open(step_path, encoding="ascii") as handle:
                last = int(handle.read().strip() or "-1")
        except (OSError, ValueError):
            last = -1
        if step <= last:
            raise Rejected("totp_replay", "Ten kod TOTP został już użyty. Poczekaj na następny kod (do 30 s).")
        self.write_root_file(step_path, f"{step}\n".encode("ascii"))
        if failures:
            try:
                os.unlink(fail_path)
            except FileNotFoundError:
                pass

    # --- processing --------------------------------------------------------------------------
    def process(self, once: bool = False) -> int:
        problems = layout_problems()
        if problems:
            raise Fatal("spool layout does not match the contract: " + "; ".join(problems), EXIT_PRECOND)
        rejected_any = False
        with FileLock(self.p(contract.EXEC_LOCK)):
            self.recover_interrupted()
            while True:
                names = self.ready_names()
                for name in names:
                    status = self.handle_file(name)
                    rejected_any = rejected_any or status != "ok"
                if once or not names:
                    break
        return EXIT_REJECTED if rejected_any else EXIT_OK

    def ready_names(self) -> list[str]:
        """Names in incoming/ to process now; waits briefly for in-flight `.json.tmp` files."""
        incoming = self.p(contract.REQUESTS_INCOMING)
        deadline = time.monotonic() + TMP_GRACE_SECONDS
        while True:
            names = sorted(os.listdir(incoming))
            pending_tmp = False
            ready = []
            for name in names:
                if name.endswith(".json.tmp"):
                    location = os.path.join(incoming, name)
                    try:
                        age = time.time() - os.lstat(location).st_mtime
                    except FileNotFoundError:
                        continue
                    if age > TMP_GRACE_SECONDS:
                        log(f"removing abandoned temporary file {name[:40]!r}")
                        self.unlink_quiet(location)
                    else:
                        pending_tmp = True
                else:
                    ready.append(name)
            if ready or not pending_tmp or time.monotonic() > deadline:
                return ready
            time.sleep(0.2)

    @staticmethod
    def unlink_quiet(location: str) -> None:
        try:
            os.unlink(location)
        except FileNotFoundError:
            pass
        except IsADirectoryError:
            shutil.rmtree(location, ignore_errors=True)

    def recover_interrupted(self) -> None:
        processing = self.p(contract.REQUESTS_PROCESSING)
        for name in sorted(os.listdir(processing)):
            stem = name[:-5] if name.endswith(".json") else ""
            log(f"request {stem or name[:40]!r} was interrupted by a previous run")
            if crypto.is_ulid(stem) and not self.seen(stem):
                self.write_result(stem, None, Outcome("error", "interrupted",
                                                      "Przetwarzanie przerwane (restart serwera). Złóż żądanie ponownie."), None)
            self.archive(stem if crypto.is_ulid(stem) else None, None, "error", "interrupted")
            self.unlink_quiet(os.path.join(processing, name))

    def seen(self, rid: str) -> bool:
        return (os.path.lexists(os.path.join(self.p(contract.REQUESTS_ARCHIVE), rid + ".json"))
                or os.path.lexists(os.path.join(self.p(contract.REQUESTS_RESULTS), rid + ".json")))

    def handle_file(self, name: str) -> str:
        incoming = self.p(contract.REQUESTS_INCOMING)
        processing = self.p(contract.REQUESTS_PROCESSING)
        stem = name[:-5] if name.endswith(".json") else ""
        file_id = stem if crypto.is_ulid(stem) else None
        work_name = (file_id or "invalid-" + crypto.new_ulid(self.clock())) + ".json"
        work = os.path.join(processing, work_name)
        try:
            os.rename(os.path.join(incoming, name), work)
        except FileNotFoundError:
            return "ok"
        except OSError as exc:
            if exc.errno in (errno.ENOTEMPTY, errno.EISDIR, errno.EEXIST):
                work = os.path.join(processing, "invalid-" + crypto.new_ulid(self.clock()))
                os.rename(os.path.join(incoming, name), work)
            else:
                raise
        request: dict | None = None
        ctx: Context | None = None
        duplicate = False
        try:
            if file_id is None:
                raise Rejected("bad_id", "Nazwa pliku żądania nie jest identyfikatorem ULID.")
            if self.seen(file_id):
                duplicate = True
                raise Rejected("duplicate_id", "Żądanie o tym identyfikatorze zostało już przetworzone.")
            raw = self.read_request_file(work)
            obj = validate.strict_json(raw)
            request = validate.envelope(obj)
            ctx = self.authenticate(request, file_id)
            if self.blackbox_active():  # nobody signs in or changes anything; the code is not consumed
                raise Rejected("blackbox", "Serwer jest w trybie czarnej skrzynki. Panel jest zablokowany do czasu "
                                           "odblokowania przez dostawcę.")
            if ctx.rtype != "console.setup":  # console.setup is authenticated by its one-time code
                self.authorize(ctx)
            outcome = self.handlers[ctx.rtype](ctx)
        except Rejected as exc:
            outcome = Outcome(exc.status, exc.code, str(exc), data=exc.data)
            if ctx is not None and ctx.rtype == "console.login" and exc.code != "unknown_user":
                outcome.audit_event = "console.login_failed"
        except Invalid as exc:
            outcome = Outcome("rejected", exc.code, str(exc))
        except Exception as exc:  # noqa: BLE001 - one bad request must not stop the queue
            log(f"unexpected error in request {file_id}: {type(exc).__name__}: {exc}")
            outcome = Outcome("error", "internal", "Błąd wewnętrzny wykonawcy. Zgłoś to dostawcy.")
        rtype = request.get("type") if isinstance(request, dict) and request.get("type") in self.handlers else None
        actor, node = self.audit_actor(request, ctx)
        audit_params = {"id": file_id or "-", "type": rtype or "-", "status": outcome.status, "code": outcome.code}
        audit_params.update(self.safe_params(rtype, ctx.params if ctx else None))
        audit_seq = self.audit("console.request", actor, audit_params, node)
        if outcome.audit_event:
            extra = {"id": file_id or "-"}
            extra.update(outcome.audit_params)
            seq = self.audit(outcome.audit_event, actor, extra, node)
            audit_seq = seq if seq is not None else audit_seq
        if file_id and not duplicate:
            self.write_result(file_id, rtype, outcome, audit_seq)
        if not duplicate:
            self.archive(file_id, request, outcome.status, outcome.code, ctx)
        self.unlink_quiet(work)
        log(f"request {file_id or name[:40]!r} type={rtype or '-'} -> {outcome.status}/{outcome.code}")
        return outcome.status

    def read_request_file(self, location: str) -> bytes:
        try:
            fd = os.open(location, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as exc:
            raise Rejected("bad_file", "Plik żądania nie jest zwykłym plikiem.") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise Rejected("bad_file", "Plik żądania nie jest zwykłym plikiem.")
            if st.st_uid != self.console_uid:
                raise Rejected("bad_owner", "Plik żądania nie należy do konsoli.")
            if st.st_size > contract.REQUEST_MAX_BYTES:
                raise Rejected("too_large", f"Żądanie większe niż {contract.REQUEST_MAX_BYTES} B.")
            raw = os.read(fd, contract.REQUEST_MAX_BYTES + 1)
            if len(raw) > contract.REQUEST_MAX_BYTES:
                raise Rejected("too_large", f"Żądanie większe niż {contract.REQUEST_MAX_BYTES} B.")
            return raw
        finally:
            os.close(fd)

    def authenticate(self, request: dict, file_id: str) -> Context:
        """Checks in contract order: id, ts, type, params, actor, auth format; account and TOTP in authorize()."""
        rid = request["id"]
        if not crypto.is_ulid(rid) or rid != file_id:
            raise Rejected("bad_id", "Identyfikator żądania nie zgadza się z nazwą pliku.")
        ts = request["ts"]
        try:
            moment = validate.parse_utc(validate.utc(ts, "ts"))
        except Invalid as exc:
            raise Rejected("bad_ts", str(exc)) from exc
        if abs(self.clock() - moment) > contract.REQUEST_MAX_AGE_SECONDS:
            raise Rejected("stale", "Żądanie jest przeterminowane (zegar lub opóźnienie > 120 s). Spróbuj ponownie.")
        rtype = request["type"]
        if rtype not in self.handlers:
            raise Rejected("bad_type", "Nieznany typ żądania.")
        params = validate.params_for(rtype, request["params"])
        actor = validate.actor(request["actor"])
        auth = validate.auth(request["auth"], rtype)
        node, tags, node_id = self.whois(actor["ip"])
        return Context(rid, rtype, params, actor["user"], actor["ip"], node, tags, auth, node_id)

    def authorize(self, ctx: Context) -> None:
        """The account exists and is enabled, and the TOTP code is fresh (anti-replay)."""
        user = self.users_doc()["users"].get(ctx.user)
        if not isinstance(user, dict) or not user.get("enabled"):
            raise Rejected("unknown_user", "Konto nie istnieje albo jest wyłączone.")
        self.check_totp(ctx.user, ctx.auth["totp"])

    def audit_actor(self, request: Any, ctx: Context | None) -> tuple[dict, str | None]:
        """Audit as the console user only when that account exists; otherwise as the executor."""
        if ctx is not None and (ctx.rtype == "console.setup" or ctx.user in self.users_doc()["users"]):
            return ctx.actor, ctx.node
        actor = {"kind": "system", "id": contract.CLI_CONSOLE_EXEC}
        if ctx is not None:
            actor["ip"] = ctx.ip
        return actor, ctx.node if ctx is not None else None

    @staticmethod
    def safe_params(rtype: str | None, params: dict | None) -> dict:
        """Technical parameters only (CONTRACT §4.2): no keys, codes, hashes or personal contact data."""
        if not rtype or not params:
            return {}
        if rtype == "contacts.set":
            return {"sections": sorted(k for k in ("primary", "secondary", "iod") if params.get(k))}
        if rtype == "features.set":
            out = {"feature": params["feature"], "enabled": params["enabled"]}
            if "ics_hosts" in params:
                out["ics_hosts_count"] = len(params["ics_hosts"])
            for key in (f"{name}_providers" for name in contract.FEATURE_PROVIDERS):
                if key in params:
                    out[key] = params[key]  # provider names only: the egress consent being given
            return out
        # person.*: login, role, device kind, mode and node ids; never names, e-mails, codes or links.
        allowed = ("hours", "release", "manifest_sha256", "not_before", "install_now", "to", "enabled", "kind",
                   "node_id", "login", "office", "role", "panel", "device", "key_ttl", "send_email", "mode", "node_ids")
        out = {k: params[k] for k in allowed if k in params}
        if rtype.startswith(("breakglass.", "lockdown.")) and params.get("reason"):
            out["reason"] = params["reason"]  # allowed by CONTRACT §4.2 (text typed by the office admin)
        return out

    def write_result(self, rid: str, rtype: str | None, outcome: Outcome, audit_seq: int | None) -> None:
        result = {"v": 1, "id": rid, "type": rtype, "status": outcome.status, "code": outcome.code,
                  "message": outcome.message, "ts": self.now_utc(), "audit_seq": audit_seq,
                  "data": outcome.data, "sensitive": outcome.sensitive}
        self.write_console_file(os.path.join(self.p(contract.REQUESTS_RESULTS), rid + ".json"), result)

    def archive(self, rid: str | None, request: dict | None, status: str, code: str, ctx: Context | None = None) -> None:
        record: dict[str, Any]
        if isinstance(request, dict):
            record = {k: v for k, v in request.items() if k != "auth"}
            if isinstance(record.get("params"), dict):
                record["params"] = {k: ("<redacted>" if k in ARCHIVE_REDACT else v) for k, v in record["params"].items()}
        else:
            record = {"id": rid, "unparsed": True}
        record["executor"] = {"status": status, "code": code, "processed_at": self.now_utc(),
                              "node": ctx.node if ctx else None}
        name = (rid or "invalid-" + crypto.new_ulid(self.clock())) + ".json"
        self.write_root_file(os.path.join(self.p(contract.REQUESTS_ARCHIVE), name), store.dump_json(record))

    # --- handlers: break-glass ------------------------------------------------------------------
    def h_breakglass_enable(self, ctx: Context) -> Outcome:
        rc, out, _ = self.run_tool(contract.CLI_BREAKGLASS, [
            "enable", "--hours", str(ctx.params["hours"]), "--reason", ctx.params["reason"],
            "--actor", ctx.actor_json, "--json"])
        out = out if isinstance(out, dict) else {}
        if rc == 0:
            return Outcome("ok", "enabled", f"Dostęp serwisowy otwarty do {self.local_time(out.get('expires_at'))}.",
                           data={k: out.get(k) for k in ("window_id", "started_at", "expires_at", "policy_asserted")})
        if rc == 20:
            return Outcome("rejected", "already_active", "Dostęp serwisowy jest już otwarty.")
        if rc == 21 and out.get("policy_asserted") is False:
            # The tailnet policy and the nft window sets are applied; only the PacketFilter check failed.
            return Outcome("error", "policy_assert_failed",
                           f"Okno otwarte do {self.local_time(out.get('expires_at'))}, ale kontrola polityki "
                           "tailnetu nie powiodła się, więc dostęp dostawcy może działać inaczej niż zapisano. "
                           "Zgłoś to dostawcy; jeśli dostęp nie jest potrzebny, zamknij okno.")
        if rc == 21 and out.get("sets_cut") is True:
            return Outcome("error", "policy_apply_failed",
                           "Nie udało się zastosować polityki tailnetu, więc okno zamknięto od razu — dostawca "
                           "pozostaje odcięty. Zgłoś to dostawcy.")
        if rc == 21:
            # sets_cut false or absent: nft took neither the idle sets nor a flush of the window sets.
            return Outcome("error", "policy_apply_failed",
                           "Nie udało się zastosować polityki tailnetu, więc okno zamknięto od razu, ale nie udało "
                           "się potwierdzić odcięcia dostawcy na zaporze serwera. Zgłoś to dostawcy pilnie.")
        return self.generic_failure(rc, out, "Otwarcie dostępu serwisowego")

    def h_breakglass_disable(self, ctx: Context) -> Outcome:
        args = ["disable", "--actor", ctx.actor_json, "--json"]
        if ctx.params["reason"]:
            args[1:1] = ["--reason", ctx.params["reason"]]
        rc, out, _ = self.run_tool(contract.CLI_BREAKGLASS, args)
        out = out if isinstance(out, dict) else {}
        if rc == 0:
            return Outcome("ok", "disabled", "Dostęp serwisowy zamknięty. Podsumowanie okna jest na stronie "
                                             "„Dostęp serwisowy”.",
                           data={k: out.get(k) for k in ("window_id", "closed_at", "close_reason")})
        if rc == 20:
            return Outcome("rejected", "not_active", "Dostęp serwisowy nie jest otwarty.")
        return self.generic_failure(rc, out, "Zamknięcie dostępu serwisowego")

    # --- handlers: updates -------------------------------------------------------------------------
    def _update(self, ctx: Context, args: list[str], what: str, ok_code: str, ok_message: str,
                timeout: int = TOOL_TIMEOUT) -> Outcome:
        rc, out, _ = self.run_tool(contract.CLI_UPDATE, [*args, "--actor", ctx.actor_json, "--json"], timeout=timeout)
        data = out.get("data") if isinstance(out, dict) and isinstance(out.get("data"), dict) else {}
        code = out.get("code") if isinstance(out, dict) and isinstance(out.get("code"), str) else None
        if rc == 0:
            return Outcome("ok", code or ok_code, self.tool_message(out, ok_message), data=data)
        if rc == 10:
            return Outcome("rejected", code or "not_pending",
                           self.tool_message(out, "To wydanie nie czeka na decyzję albo jego skrót się zmienił. "
                                                  "Odśwież stronę aktualizacji."))
        if rc == 13:
            return Outcome("error", code or "rollback_reverted",
                           self.tool_message(out, "Wycofanie nie przeszło kontroli zdrowia; przywrócono poprzednią "
                                                  "wersję."))
        if rc == 14:
            return Outcome("error", code or "rollback_failed",
                           self.tool_message(out, "Wycofanie nie powiodło się — stan krytyczny. Natychmiast zgłoś to "
                                                  "dostawcy."))
        if rc == 4 and args[0] == "autosecurity":
            return Outcome("rejected", code or "policy_forbids",
                           self.tool_message(out, "Polityka serwera nie pozwala na tę zmianę."))
        return self.generic_failure(rc, out, what)

    def h_update_approve(self, ctx: Context) -> Outcome:
        args = ["approve", "--release", ctx.params["release"], "--manifest-sha256", ctx.params["manifest_sha256"]]
        if "not_before" in ctx.params:
            args += ["--not-before", ctx.params["not_before"]]
        if ctx.params.get("install_now"):
            # Skips only the night install window; channel delays, promotion and egress gates still apply.
            # legatto-update starts its own run in the background; the result does not wait for the install.
            args.append("--install-now")
            message = (f"Wydanie {ctx.params['release']} zatwierdzone do instalacji teraz — bez czekania na okno "
                       "nocne, ale nie wcześniej niż po obowiązkowym opóźnieniu kanału.")
        else:
            message = f"Wydanie {ctx.params['release']} zatwierdzone; instalacja w najbliższym oknie."
        return self._update(ctx, args, "Zatwierdzenie wydania", "approved", message)

    def h_update_reject(self, ctx: Context) -> Outcome:
        args = ["reject", "--release", ctx.params["release"], "--manifest-sha256", ctx.params["manifest_sha256"]]
        if ctx.params["reason"]:
            args += ["--reason", ctx.params["reason"]]
        return self._update(ctx, args, "Odrzucenie wydania", "declined", f"Wydanie {ctx.params['release']} odrzucone.")

    def h_update_rollback(self, ctx: Context) -> Outcome:
        args = ["rollback"] + (["--to", ctx.params["to"]] if "to" in ctx.params else [])
        return self._update(ctx, args, "Wycofanie wydania", "rolled_back", "Przywrócono poprzednią wersję.",
                            timeout=LONG_TOOL_TIMEOUT)

    def h_update_autosecurity(self, ctx: Context) -> Outcome:
        enabled = ctx.params["enabled"]
        return self._update(ctx, ["autosecurity", "--enabled", "true" if enabled else "false"],
                            "Zmiana automatycznych poprawek bezpieczeństwa", "autosecurity_set",
                            "Automatyczne poprawki bezpieczeństwa " + ("włączone." if enabled else "wyłączone."))

    # --- handlers: tailnet devices -------------------------------------------------------------------
    def h_device_revoke(self, ctx: Context) -> Outcome:
        nodes = (store.read_json(self.p(contract.CONSOLE_SNAPSHOT)) or {}).get("nodes", {}).get("items") or []
        for node in nodes:
            if isinstance(node, dict) and str(node.get("id")) == ctx.params["node_id"] \
                    and contract.TAG_SERVER in (node.get("tags") or []):
                return Outcome("rejected", "server_node", "Nie można usunąć węzła serwera.")
        rc, out, _ = self.run_tool(contract.CLI_TAILNET, ["revoke", "--node-id", ctx.params["node_id"],
                                                          "--actor", ctx.actor_json, "--json"])
        if rc == 0:
            self.forget_nodes([ctx.params["node_id"]])
            self.refresh_snapshot()
            name = out.get("name") if isinstance(out, dict) else None
            return Outcome("ok", "revoked", f"Urządzenie {name or ctx.params['node_id']} odłączone od sieci biura.",
                           data={"node_id": ctx.params["node_id"], "name": name})
        if rc == 24:
            return Outcome("rejected", "unknown_node", "Nie ma takiego urządzenia.")
        if rc == 2:
            return Outcome("rejected", "server_node", "Tego węzła nie można usunąć.")
        return self.generic_failure(rc, out, "Usunięcie urządzenia")

    # --- handlers: features and egress ----------------------------------------------------------------
    def h_features_set(self, ctx: Context) -> Outcome:
        location = self.p(contract.FEATURES)
        try:
            with open(location, "rb") as handle:
                previous = handle.read()
            doc = json.loads(previous)
        except (OSError, ValueError):
            return Outcome("error", "precondition", "Brak pliku funkcji biura na serwerze. Zgłoś to dostawcy.")
        if not isinstance(doc, dict) or not isinstance(doc.get("features"), dict):
            return Outcome("error", "precondition", "Plik funkcji biura jest uszkodzony. Zgłoś to dostawcy.")
        if doc.get("v") != FEATURES_FILE_VERSION:
            return Outcome("error", "precondition", "Plik funkcji biura ma nieaktualny format (wymaga prac "
                                                    "serwisowych dostawcy). Zgłoś to dostawcy.")
        feature, enabled = ctx.params["feature"], ctx.params["enabled"]
        updated = {"v": FEATURES_FILE_VERSION, "updated_at": self.now_utc(),
                   "features": {name: bool(doc["features"].get(name, False)) for name in contract.FEATURE_NAMES},
                   "ics_hosts": [h for h in doc.get("ics_hosts") or [] if isinstance(h, str)]}
        for name, catalog in contract.FEATURE_PROVIDERS.items():
            chosen = doc.get(f"{name}_providers")
            updated[f"{name}_providers"] = [p for p in catalog if isinstance(chosen, list) and p in chosen]
        updated["features"][feature] = enabled
        for key in ["ics_hosts"] + [f"{name}_providers" for name in contract.FEATURE_PROVIDERS]:
            if key in ctx.params:
                updated[key] = ctx.params[key]
        self.write_console_file(location, updated)
        rc, out, _ = self.run_tool(contract.CLI_EGRESS, ["apply", "--actor", ctx.actor_json, "--json"],
                                   timeout=LONG_TOOL_TIMEOUT)
        if rc == 0:
            state = "włączona" if enabled else "wyłączona"
            return Outcome("ok", "feature_set", f"Funkcja „{feature}” {state}; reguły ruchu wychodzącego zastosowane.",
                           data={"feature": feature, "enabled": enabled})
        store.atomic_write(location, previous, mode=0o640, uid=0, gid=self.console_gid)
        if rc == 42:
            return Outcome("rejected", "egress_invalid",
                           self.tool_message(out, "Reguły ruchu wychodzącego odrzucone (np. niepoprawny host). "
                                                  "Zmiana wycofana."))
        failure = self.generic_failure(rc, out, "Zmiana funkcji (zmiana wycofana)")
        return failure

    # --- handlers: recovery pack -----------------------------------------------------------------------
    def h_recovery_generate(self, ctx: Context) -> Outcome:
        state = self.recovery_state()
        if state.get("state") == "confirmed":
            return Outcome("rejected", "recovery_confirmed",
                           "Pakiet odzyskiwania został już zapisany i potwierdzony. Nowy pakiet może odblokować tylko "
                           "dostawca — jeśli pakiet zaginął lub wyciekł, zgłoś to dostawcy natychmiast.")
        rc, out, _ = self.run_tool(contract.CLI_RECOVERY_PACK, ["generate", "--json", "--actor", ctx.actor_json],
                                   timeout=LONG_TOOL_TIMEOUT, holds_lock=True)
        if rc != 0:
            return self.generic_failure(rc, out, "Generowanie pakietu odzyskiwania")
        if not isinstance(out, dict) or not isinstance(out.get("password"), str):
            return Outcome("error", "tool_output", "Narzędzie pakietu nie zwróciło hasła. Zgłoś to dostawcy.")
        recovery_dir = self.p(contract.RECOVERY_DIR)
        files = {}
        for key in ("file", "card"):
            value = out.get(key)
            if value is None:
                continue
            name = os.path.basename(value) if isinstance(value, str) else ""
            full = os.path.join(recovery_dir, name)
            if (not name or os.path.dirname(value) not in (contract.RECOVERY_DIR, recovery_dir)
                    or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name)
                    or os.path.islink(full) or not os.path.isfile(full)):
                return Outcome("error", "tool_output", "Pakiet zapisano poza katalogiem pakietów. Zgłoś to dostawcy.")
            files[key] = name
        if "file" not in files:
            return Outcome("error", "tool_output", "Narzędzie pakietu nie zwróciło pliku. Zgłoś to dostawcy.")
        data = {"password": out["password"], "sha256": out.get("sha256"), "bytes": out.get("bytes"),
                "items": out.get("items") or [], **files}
        self.write_console_file(self.p(contract.RECOVERY_STATE_FILE),
                                {"v": 1, "state": "generated", "generated_at": self.now_utc(),
                                 "generated_by": ctx.user, "sha256": out.get("sha256"), "request": ctx.rid})
        return Outcome("ok", "generated", "Pakiet odzyskiwania gotowy. Pobierz pliki i zapisz hasło — znikną po 10 "
                                          "minutach.", data=data, sensitive=True)

    def recovery_state(self) -> dict:
        doc = store.read_json(self.p(contract.RECOVERY_STATE_FILE))
        return doc if isinstance(doc, dict) else {}

    def h_recovery_confirm(self, ctx: Context) -> Outcome:
        state = self.recovery_state()
        if state.get("state") == "confirmed":
            return Outcome("rejected", "recovery_confirmed", "Pakiet odzyskiwania jest już potwierdzony.")
        if state.get("state") != "generated" or state.get("sha256") != ctx.params["sha256"]:
            return Outcome("rejected", "recovery_unknown",
                           "Nie ma takiego pakietu do potwierdzenia. Wygeneruj pakiet ponownie.")
        state.update({"state": "confirmed", "confirmed_at": self.now_utc(), "confirmed_by": ctx.user})
        self.write_console_file(self.p(contract.RECOVERY_STATE_FILE), state)
        rid = state.get("request")
        if isinstance(rid, str) and crypto.is_ulid(rid):  # the office has the files: drop them and the passphrase now
            location = os.path.join(self.p(contract.REQUESTS_RESULTS), rid + ".json")
            result = store.read_json(location)
            if isinstance(result, dict):
                self.remove_recovery_files(result)
            self.unlink_quiet(location)
        return Outcome("ok", "recovery_confirmed", "Zapisanie pakietu odzyskiwania potwierdzone. Pliki i hasło "
                                                   "usunięto z serwera.",
                       audit_event="console.recovery.confirm", audit_params={"sha256": ctx.params["sha256"]})

    # --- handlers: first-run guide ---------------------------------------------------------------------
    def h_onboarding(self, ctx: Context) -> Outcome:
        """End of the first-run guide: contacts, the Poseł's CRM account and the recovery pack are mandatory."""
        contacts = store.read_json(self.p(contract.INCIDENT_CONTACTS))
        if not (isinstance(contacts, dict) and isinstance(contacts.get("primary"), dict)):
            return Outcome("rejected", "onboarding_incomplete", "Najpierw zapisz kontakty incydentów.")
        if self.recovery_state().get("state") != "confirmed":
            return Outcome("rejected", "onboarding_incomplete", "Najpierw zapisz i potwierdź pakiet odzyskiwania.")
        crm = self.crm_section(refresh=True)
        if crm.get("ok") and not crm.get("posel_configured") and not self.posel_person():
            return Outcome("rejected", "onboarding_incomplete", "Najpierw dodaj konto Posła. To robi się raz, w "
                                                                "pierwszej konfiguracji.")
        self.write_console_file(self.p(contract.ONBOARDING_FILE),
                                {"v": 1, "completed_at": self.now_utc(), "completed_by": ctx.user})
        return Outcome("ok", "onboarding_done", "Pierwsza konfiguracja zakończona.")

    # --- handlers: lockdown, black box, export ---------------------------------------------------------
    def blackbox_active(self) -> bool:
        doc = store.read_json(os.path.join(self.p(contract.STATUS_DIR), "lockdown.json"))
        return isinstance(doc, dict) and doc.get("mode") == "blackbox"

    def _lockdown(self, ctx: Context, args: list[str]) -> tuple[int, dict]:
        rc, out, _ = self.run_tool(contract.CLI_LOCKDOWN, [*args, "--actor", ctx.actor_json, "--json"],
                                   timeout=LONG_TOOL_TIMEOUT)
        return rc, out if isinstance(out, dict) else {}

    def h_lockdown_enable(self, ctx: Context) -> Outcome:
        rc, out = self._lockdown(ctx, ["enable", "--reason", ctx.params["reason"]])
        if rc == 0:
            return Outcome("ok", "lockdown_enabled", self.tool_message(
                out, "Blokada tymczasowa włączona: CRM zamknięty dla wszystkich, sesje wylogowane."),
                data={k: out.get(k) for k in ("mode", "since", "sessions_revoked", "breakglass_closed")})
        if rc == 20:
            return Outcome("rejected", "already_locked", "Blokada jest już włączona.")
        return self.generic_failure(rc, out, "Włączenie blokady tymczasowej")

    def h_lockdown_disable(self, ctx: Context) -> Outcome:
        args = ["disable"] + (["--reason", ctx.params["reason"]] if ctx.params["reason"] else [])
        rc, out = self._lockdown(ctx, args)
        if rc == 0:
            return Outcome("ok", "lockdown_disabled",
                           self.tool_message(out, "Blokada zdjęta: CRM znów działa dla personelu."),
                           data={"mode": out.get("mode")})
        if rc == 20:
            return Outcome("rejected", "not_locked", "Blokada tymczasowa nie jest włączona.")
        if rc == 21:
            return Outcome("rejected", "blackbox", "Czarnej skrzynki nie zdejmuje się z panelu.")
        return self.generic_failure(rc, out, "Zdjęcie blokady tymczasowej")

    def h_lockdown_blackbox(self, ctx: Context) -> Outcome:
        if ctx.params["office"] != self.env.get("LEGATTO_SLUG"):
            return Outcome("rejected", "bad_confirmation", "Wpisany identyfikator biura się nie zgadza.")
        rc, out = self._lockdown(ctx, ["blackbox", "--office", ctx.params["office"], "--reason", ctx.params["reason"]])
        if rc == 0:
            return Outcome("ok", "blackbox_started", self.tool_message(
                out, "Czarna skrzynka włączona: dostęp odcięty, dane są szyfrowane."),
                data={k: out.get(k) for k in ("mode", "state", "since")})
        if rc == 20:
            return Outcome("rejected", "already_blackbox", "Czarna skrzynka jest już włączona.")
        if rc == 22:
            return Outcome("rejected", "blackbox_unavailable",
                           self.tool_message(out, "Czarna skrzynka nie jest skonfigurowana na tym serwerze (brak klucza "
                                                  "dostawcy). Użyj blokady tymczasowej i zadzwoń do dostawcy."))
        return self.generic_failure(rc, out, "Włączenie czarnej skrzynki")

    def h_export_start(self, ctx: Context) -> Outcome:
        rc, out, _ = self.run_tool(contract.CLI_EXPORT, ["start", "--id", ctx.rid, "--actor", ctx.actor_json, "--json"])
        out = out if isinstance(out, dict) else {}
        if rc == 0:
            return Outcome("ok", "export_started", self.tool_message(
                out, "Eksport rozpoczęty. Przygotowanie archiwum może potrwać kilka minut."),
                data={"export_id": ctx.rid, "state": out.get("state", "running")})
        if rc == 20:
            return Outcome("rejected", "export_running", "Trwa już inny eksport. Poczekaj na jego zakończenie.")
        if rc == 21:
            return Outcome("rejected", "blackbox", "Eksport jest niedostępny w trybie czarnej skrzynki.")
        return self.generic_failure(rc, out, "Eksport danych")

    # --- people registry (office console „Osoby”) --------------------------------------------------
    def people_doc(self) -> dict:
        return people.load(self.p(contract.CONSOLE_PEOPLE))

    def save_people(self, doc: dict) -> None:
        doc["v"] = 1
        doc["updated_at"] = self.now_utc()
        self.write_console_file(self.p(contract.CONSOLE_PEOPLE), doc)

    def new_person(self, login: str, full_name: str, email: str | None, role: str, panel: bool, crm_id: str | None,
                   created_by: str) -> dict:
        return {"login": login, "full_name": full_name, "email": email, "role": role, "panel": panel,
                "crm_id": crm_id, "state": "active", "created_at": self.now_utc(), "created_by": created_by,
                "link_issued_at": None, "devices": {}, "keys": [], "waiting": [], "unfinished": []}

    def posel_person(self) -> bool:
        return any(p.get("role") == "posel" for p in people.active(self.people_doc()).values())

    def person(self, login: str, allow_removed: bool = False) -> tuple[dict, dict]:
        doc = self.people_doc()
        record = doc["people"].get(login)
        if record is None or (record.get("state") == "removed" and not allow_removed):
            raise Rejected("unknown_person", "Nie ma takiej osoby na liście.")
        return doc, record

    def staff_list(self) -> list[str]:
        doc = store.read_json(self.p(contract.STAFF_FILE))
        items = doc.get("staff") if isinstance(doc, dict) else doc if isinstance(doc, list) else None
        if doc is None:
            if os.path.exists(self.p(contract.STAFF_FILE)):
                raise Rejected("staff_unreadable", "Lista personelu na serwerze jest nieczytelna. Zgłoś to dostawcy.",
                               status="error")
            items = []
        if not isinstance(items, list):
            raise Rejected("staff_unreadable", "Lista personelu na serwerze jest nieczytelna. Zgłoś to dostawcy.",
                           status="error")
        return sorted(x for x in items if isinstance(x, str))

    def set_staff(self, ctx: Context, staff: list[str]) -> None:
        """legatto-tailnet staff-set: Headscale users, group:staff in the policy; removed logins lose their nodes."""
        with tempfile.TemporaryDirectory(prefix="legatto-staff-") as tmp:
            source = os.path.join(tmp, "staff.json")
            with open(source, "w", encoding="utf-8") as handle:
                json.dump({"v": 1, "staff": sorted(set(staff))}, handle)
            rc, out, _ = self.run_tool(contract.CLI_TAILNET, ["staff-set", "--file", source,
                                                              "--actor", ctx.actor_json, "--json"])
        if rc != 0:
            failure = self.generic_failure(rc, out, "Sieć biura (lista personelu)")
            raise Rejected(failure.code, failure.message, failure.status)

    def ensure_staff(self, ctx: Context, login: str) -> list[str] | None:
        """Put `login` on the staff list; the previous list when it was added now (for a rollback), else None."""
        staff = self.staff_list()
        if login in staff:
            return None
        self.set_staff(ctx, staff + [login])
        return staff

    def drop_staff(self, ctx: Context, login: str) -> None:
        staff = self.staff_list()
        if login in staff:
            self.set_staff(ctx, [x for x in staff if x != login])

    def tailnet(self, ctx: Context, args: list[str]) -> tuple[int, dict]:
        rc, out, _ = self.run_tool(contract.CLI_TAILNET, [*args, "--actor", ctx.actor_json, "--json"])
        return rc, out if isinstance(out, dict) else {}

    def forget_nodes(self, node_ids: list[str]) -> None:
        doc = self.people_doc()
        changed = False
        for person in doc["people"].values():
            for node_id in node_ids:
                if person["devices"].pop(str(node_id), None) is not None:
                    changed = True
        if changed:
            self.save_people(doc)

    # CRM accounts: legatto-stack crm-accounts -> the app's crm-accounts.mjs (CONTRACT §4.6).
    CRM_ERRORS = {
        "email_taken": "Ten adres e-mail ma już konto w CRM.",
        "posel_exists": "CRM ma już konto Posła. Kolejnych Posłów nie dodaje się w panelu.",
        "pending_other": "Inne konto Posła czeka już na ustawienie hasła. Dokończ je albo zgłoś to dostawcy.",
        "resend_missing": "Wysyłka e-maili nie jest skonfigurowana (CRM → Integracje → Powiadomienia). Przekaż link "
                          "osobiście.",
        "posel_locked": "Konto Posła zmienia tylko dostawca, na wniosek biura.",
        "not_found": "Nie ma takiego konta w CRM.",
        "inactive": "Konto w CRM jest zablokowane.",
        "office_invalid": "Biuro w CRM nie istnieje albo jest nieaktywne. Zgłoś to dostawcy.",
        "config": "CRM nie jest skonfigurowany do zakładania kont (adres przekierowania). Zgłoś to dostawcy.",
        "unavailable": "CRM teraz nie działa (np. trwa aktualizacja). Spróbuj ponownie za kilka minut.",
    }

    def crm(self, ctx: Context | None, cmd: str, *options: str) -> tuple[int, dict]:
        """(exit code, JSON) of `legatto-stack crm-accounts CMD`; options are --name=value, the panel login
        goes to the app audit as --actor (every command but list)."""
        actor = ["--actor=" + ctx.user] if ctx is not None else []
        rc, out, _ = self.run_tool(contract.CLI_STACK, ["crm-accounts", cmd, *options, *actor, "--json"])
        return rc, out if isinstance(out, dict) else {}

    def crm_failure(self, rc: int, out: dict, what: str) -> Rejected:
        error = out.get("error") if isinstance(out.get("error"), str) else ""
        if error in self.CRM_ERRORS:
            status = "error" if error in ("config", "unavailable", "office_invalid") else "rejected"
            return Rejected("crm_" + error, f"{what}: {self.CRM_ERRORS[error]}", status)
        failure = self.generic_failure(rc, out, what)
        return Rejected(failure.code, failure.message, failure.status)

    def crm_list(self) -> dict:
        rc, out = self.crm(None, "list")
        if rc != 0 or out.get("ok") is not True or not isinstance(out.get("accounts"), list):
            raise Rejected("crm_failed", "crm")
        keep = ("id", "email", "full_name", "role", "is_active", "password_set", "banned")
        accounts = [{k: a.get(k) for k in keep} for a in out["accounts"]
                    if isinstance(a, dict) and isinstance(a.get("id"), str) and validate.UUID_RE.fullmatch(a["id"])]
        return {"accounts": accounts, "resend": out.get("resend") is True,
                "posel_configured": out.get("posel_configured") is True}

    def crm_link_of(self, out: dict) -> str:
        link = out.get("link")
        if not isinstance(link, str) or not re.fullmatch(r"https://[^\s\"'<>]{10,2000}", link):
            raise Rejected("tool_output", "CRM nie zwrócił linku. Zgłoś to dostawcy.", status="error")
        return link

    def crm_open(self, ctx: Context, email: str, full_name: str, role: str, send_email: bool, what: str) -> dict:
        """New CRM account, or the inactive account of a former person with that e-mail back in use.

        Returns {"id", "link", "emailed", "reused"}; raises Rejected."""
        options = ["--email=" + email, "--full-name=" + full_name, "--role=" + role]
        if send_email:
            options.append("--send-email")
        rc, out = self.crm(ctx, "create", *options)
        if rc == 0 and out.get("ok") is True and isinstance(out.get("id"), str):
            return {"id": out["id"], "link": self.crm_link_of(out), "emailed": out.get("emailed") is True,
                    "reused": False}
        # A former person's account (inactive, same e-mail) comes back: enable, role, new link.
        if out.get("error") != "email_taken" or not isinstance(out.get("id"), str) or out.get("is_active") is not False \
                or role == "posel" or self.person_by_crm(out["id"]):
            raise self.crm_failure(rc, out, what)
        account_id = out["id"]
        link_options = ("--send-email",) if send_email else ()
        for cmd, extra in (("enable", ()), ("set-role", ("--role=" + role,)), ("link", link_options)):
            rc, out = self.crm(ctx, cmd, "--id=" + account_id, *extra)
            if rc != 0 or out.get("ok") is not True:
                raise self.crm_failure(rc, out, what)
        return {"id": account_id, "link": self.crm_link_of(out), "emailed": out.get("emailed") is True,
                "reused": True}

    def person_by_crm(self, crm_id: str) -> str | None:
        return next((login for login, p in people.active(self.people_doc()).items() if p.get("crm_id") == crm_id), None)

    def panel_account(self, login: str, display_name: str) -> dict:
        """Console account with a start password (changed at first login) and a TOTP seed, shown once."""
        initial = crypto.new_password()
        secret = self._new_account(login, display_name, crypto.scrypt_hash(initial), True)
        return {"login": login, "initial_password": initial, "totp_secret": secret,
                "otpauth_uri": crypto.otpauth_uri(secret, login, self.issuer)}

    def remove_panel_account(self, login: str) -> bool:
        doc = self.users_doc()
        if login not in doc["users"]:
            return False
        del doc["users"][login]
        self.save_users(doc)
        self.remove_user_files(login)
        return True

    def set_panel_enabled(self, login: str, enabled: bool) -> bool:
        doc = self.users_doc()
        user = doc["users"].get(login)
        if not isinstance(user, dict):
            return False
        user["enabled"] = enabled
        self.save_users(doc)
        return True

    def other_admins(self, login: str) -> list[str]:
        return [u for u in store.regular_active_users(self.users_doc()["users"]) if u != login]

    def device_key(self, ctx: Context, login: str, panel: bool, ttl: str) -> dict:
        kind = "office-device" if panel else "staff"
        rc, out = self.tailnet(ctx, ["enroll", "--kind", kind, "--login", login, "--ttl", ttl])
        if rc == 0 and isinstance(out.get("key"), str):
            return out
        if rc == 0:
            raise Rejected("tool_output", "Narzędzie nie zwróciło klucza urządzenia. Zgłoś to dostawcy.", status="error")
        if rc == 24:
            raise Rejected("unknown_login", "Osoby nie ma na liście personelu sieci biura. Zgłoś to dostawcy.",
                           status="error")
        failure = self.generic_failure(rc, out, "Klucz urządzenia")
        raise Rejected(failure.code, failure.message, failure.status)

    def key_data(self, out: dict) -> dict:
        return {"key": out["key"], "expires_at": out.get("expires_at"), "login_server": out.get("login_server")}

    def record_key(self, person: dict, out: dict, device: str, label: str) -> None:
        if out.get("key_id"):
            person["keys"].append({"key_id": str(out["key_id"]), "kind": device, "label": label,
                                   "expires_at": out.get("expires_at"), "created_at": self.now_utc()})

    def urls(self) -> dict:
        crm_host = self.env.get("LEGATTO_HOST_CRM") or ""
        admin_host = self.env.get("LEGATTO_HOST_ADMIN") or ""
        vpn_host = self.env.get("LEGATTO_HOST_VPN") or ""
        return {"crm_url": f"https://{crm_host}/" if crm_host else None,
                "panel_url": f"https://{admin_host}/console/" if admin_host else None,
                "login_server": f"https://{vpn_host}" if vpn_host else None}

    def check_new_login(self, login: str) -> None:
        doc = self.people_doc()
        if login in people.active(doc):
            raise Rejected("exists", f"Osoba z loginem {login} już jest na liście. Wybierz inny login.")
        if login in self.users_doc()["users"] or login in self.staff_list():
            raise Rejected("exists", f"Login {login} jest już używany (panel albo sieć biura) przez osobę spoza listy. "
                                     "Połącz go z osobą: Osoby → „Połącz z osobą”.")

    # --- handlers: people ------------------------------------------------------------------------------
    def h_person_add(self, ctx: Context) -> Outcome:
        """CRM account + tailnet access + panel account in one request; earlier steps are undone on failure."""
        p = ctx.params
        login, role = p["login"], p["role"]
        self.check_new_login(login)
        if role == "posel":
            if os.path.exists(self.p(contract.ONBOARDING_FILE)):
                return Outcome("rejected", "posel_after_setup", "Konto Posła zakłada się tylko w pierwszej "
                                                                "konfiguracji. Kolejnych Posłów nie dodaje się w panelu.")
            if self.posel_person():
                return Outcome("rejected", "posel_exists", "Konto Posła już jest na liście osób.")
        previous_staff = self.ensure_staff(ctx, login)
        try:
            account = self.crm_open(ctx, p["email"], p["full_name"], role, p["send_email"], "Konto w CRM")
        except Rejected:
            if previous_staff is not None:
                self.set_staff(ctx, previous_staff)
            raise
        record = self.new_person(login, p["full_name"], p["email"], role, p["panel"], account["id"], ctx.user)
        record["link_issued_at"] = self.now_utc()
        key = None
        if p["device"] == "android":
            try:
                out = self.device_key(ctx, login, p["panel"], p["key_ttl"])
            except Rejected as exc:
                self.crm(ctx, "remove" if not account["reused"] else "disable", "--id=" + account["id"])
                if previous_staff is not None:
                    self.set_staff(ctx, previous_staff)
                raise Rejected(exc.code, exc.args[0] + " Konto w CRM wycofano.", exc.status) from None
            self.record_key(record, out, "android", p["device_label"])
            key = self.key_data(out)
        elif p["device"] in ("iphone", "computer"):
            record["waiting"].append({"kind": p["device"], "label": p["device_label"], "since": self.now_utc()})
        panel = self.panel_account(login, p["full_name"]) if p["panel"] else None
        doc = self.people_doc()
        doc["people"][login] = record
        self.save_people(doc)
        self.refresh_snapshot(only=("crm", "staff"))
        creator = (self.users_doc()["users"].get(ctx.user) or {}).get("display_name") or ctx.user
        data = {"person": {k: record[k] for k in ("login", "full_name", "email", "role", "panel")},
                "device": p["device"], "device_label": p["device_label"], "key": key,
                "crm": {"link": account["link"], "emailed": account["emailed"]}, "panel": panel,
                "prepared_by": creator, "prepared_at": self.now_utc(), **self.urls()}
        return Outcome("ok", "person_added", f"Dostęp dla {p['full_name']} gotowy. Przekaż kartę osobiście — zniknie "
                                             "z panelu po 10 minutach.", data=data, sensitive=True,
                       audit_event="console.person.add",
                       audit_params={"login": login, "role": role, "panel": p["panel"], "device": p["device"],
                                     "crm_id": account["id"], "emailed": account["emailed"],
                                     "reused": account["reused"]})

    def h_person_import(self, ctx: Context) -> Outcome:
        """Registry entry for a person from before contract 4 (staff login, panel account, CRM account)."""
        p = ctx.params
        login = p["login"]
        doc = self.people_doc()
        if login in people.active(doc):
            return Outcome("rejected", "exists", f"Osoba z loginem {login} już jest na liście.")
        users = self.users_doc()["users"]
        panel = isinstance(users.get(login), dict) and users[login].get("kind") != "emergency"
        role, email, crm_id = ("administrator" if panel else "pracownik"), None, None
        if p["crm_id"]:
            account = people.crm_index(self.crm_section(refresh=True).get("accounts") or []).get(p["crm_id"])
            if account is None:
                return Outcome("rejected", "crm_not_found", "Nie ma takiego konta w CRM.")
            if self.person_by_crm(p["crm_id"]):
                return Outcome("rejected", "crm_linked", "To konto CRM jest już połączone z inną osobą.")
            crm_id, email = p["crm_id"], account.get("email")
            role = account.get("role") if account.get("role") in contract.PERSON_ROLES else role
        record = self.new_person(login, p["full_name"], email, role, panel, crm_id, ctx.user)
        record["imported"] = True
        doc["people"][login] = record
        self.save_people(doc)
        self.refresh_snapshot(only=("nodes",))
        return Outcome("ok", "person_imported", f"{p['full_name']} jest na liście osób.",
                       audit_event="console.person.import",
                       audit_params={"login": login, "role": role, "panel": panel, "crm_id": crm_id or "-"})

    def h_person_crm_create(self, ctx: Context) -> Outcome:
        doc, record = self.person(ctx.params["login"])
        if record.get("crm_id"):
            return Outcome("rejected", "crm_exists", "Ta osoba ma już konto w CRM. Użyj „Nowy link do CRM”.")
        account = self.crm_open(ctx, ctx.params["email"], record["full_name"], record["role"],
                                ctx.params["send_email"], "Konto w CRM")
        doc, record = self.person(ctx.params["login"])
        record.update({"crm_id": account["id"], "email": ctx.params["email"], "link_issued_at": self.now_utc()})
        self.save_people(doc)
        self.refresh_snapshot(only=("crm",))
        return Outcome("ok", "crm_created", "Konto w CRM utworzone. Przekaż link osobiście — zniknie z panelu po 10 "
                                            "minutach.",
                       data={"person": {k: record[k] for k in ("login", "full_name", "email", "role")},
                             "link": account["link"], "emailed": account["emailed"], **self.urls()},
                       sensitive=True, audit_event="console.person.crm",
                       audit_params={"login": record["login"], "action": "create", "crm_id": account["id"]})

    def h_person_crm_link(self, ctx: Context) -> Outcome:
        doc, record = self.person(ctx.params["login"])
        if not record.get("crm_id"):
            return Outcome("rejected", "crm_missing", "Ta osoba nie ma jeszcze konta w CRM.")
        if record.get("state") == "paused":
            return Outcome("rejected", "paused", "Osoba ma przerwę. Najpierw zakończ przerwę.")
        options = ["--send-email"] if ctx.params["send_email"] else []
        rc, out = self.crm(ctx, "link", "--id=" + record["crm_id"], *options)
        if rc != 0 or out.get("ok") is not True:
            raise self.crm_failure(rc, out, "Nowy link do CRM")
        link = self.crm_link_of(out)
        kind = "recovery" if out.get("kind") == "recovery" else "invite"
        emailed = out.get("emailed") is True
        record["link_issued_at"] = self.now_utc()
        self.save_people(doc)
        message = "Nowy link do CRM gotowy; poprzedni przestał działać."
        message += " Wysłano go też e-mailem." if emailed else " Przekaż go osobiście."
        if ctx.params["send_email"] and not emailed:
            message += " Wysyłka e-mailem nie powiodła się."
        return Outcome("ok", "crm_link", message,
                       data={"person": {k: record[k] for k in ("login", "full_name", "email", "role")}, "link": link,
                             "kind": kind, "emailed": emailed, **self.urls()},
                       sensitive=True, audit_event="console.person.crm",
                       audit_params={"login": record["login"], "action": "link", "kind": kind,
                                     "crm_id": record["crm_id"], "emailed": emailed})

    def h_person_crm_reset_mfa(self, ctx: Context) -> Outcome:
        """Lost phone: the CRM 2FA factors go away (sessions revoked) and a new one-time link is shown once.
        Allowed for every person, the Poseł included: the next login enrols a new authenticator."""
        doc, record = self.person(ctx.params["login"])
        if not record.get("crm_id"):
            return Outcome("rejected", "crm_missing", "Ta osoba nie ma jeszcze konta w CRM.")
        if record.get("state") == "paused":
            return Outcome("rejected", "paused", "Osoba ma przerwę. Najpierw zakończ przerwę.")
        rc, out = self.crm(ctx, "reset-mfa", "--id=" + record["crm_id"])
        if rc != 0 or out.get("ok") is not True:
            raise self.crm_failure(rc, out, "Wyłączenie 2FA w CRM")
        options = ["--send-email"] if ctx.params["send_email"] else []
        rc, out = self.crm(ctx, "link", "--id=" + record["crm_id"], *options)
        if rc != 0 or out.get("ok") is not True:
            failure = self.crm_failure(rc, out, "2FA w CRM wyłączone, ale nowy link")
            raise Rejected(failure.code, failure.args[0] + " Użyj „Nowy link do CRM”.", "error")
        link = self.crm_link_of(out)
        kind = "recovery" if out.get("kind") == "recovery" else "invite"
        emailed = out.get("emailed") is True
        record["link_issued_at"] = self.now_utc()
        self.save_people(doc)
        return Outcome("ok", "crm_mfa_reset", "2FA w CRM wyłączone, osoba wylogowana wszędzie. Przy następnym logowaniu "
                                              "(swoim hasłem albo przez nowy link) zeskanuje nowy kod w aplikacji "
                                              "uwierzytelniającej."
                       + (" Link wysłano też e-mailem." if emailed else ""),
                       data={"person": {k: record[k] for k in ("login", "full_name", "email", "role")}, "link": link,
                             "kind": kind, "emailed": emailed, **self.urls()},
                       sensitive=True, audit_event="console.person.crm",
                       audit_params={"login": record["login"], "action": "reset_mfa", "kind": kind,
                                     "crm_id": record["crm_id"], "emailed": emailed})

    def h_person_role_set(self, ctx: Context) -> Outcome:
        login, role = ctx.params["login"], ctx.params["role"]
        doc, record = self.person(login)
        previous = record.get("role")
        if previous == "posel":
            return Outcome("rejected", "posel_locked", self.CRM_ERRORS["posel_locked"])
        if login == ctx.user:
            return Outcome("rejected", "self", "Nie możesz zmienić własnej roli. Poproś innego administratora.")
        panel_before, panel_after = bool(record.get("panel")), role == "administrator"
        if previous == role and panel_before == panel_after:  # an administrator without a panel account gets one
            return Outcome("rejected", "same_role", "Ta osoba ma już tę rolę.")
        if panel_before and not panel_after and not self.other_admins(login):
            return Outcome("rejected", "last_admin", "To ostatni administrator biura. Najpierw dodaj drugiego.")
        snap = self.refresh_snapshot(only=("nodes",)).get("nodes") or {}
        if not snap.get("ok"):
            return Outcome("error", "nodes_failed", "Nie udało się odczytać urządzeń sieci biura. Spróbuj ponownie za "
                                                    "minutę.")
        if record.get("crm_id") and previous != role:
            rc, out = self.crm(ctx, "set-role", "--id=" + record["crm_id"], "--role=" + role)
            if rc != 0 or out.get("ok") is not True:
                raise self.crm_failure(rc, out, "Zmiana roli w CRM")
        doc, record = self.person(login)
        mine = people.person_nodes(login, [n for n in snap.get("items") or [] if isinstance(n, dict)], doc)
        panel = None
        revoked: list[str] = []
        if panel_after and not panel_before:
            for node in mine:
                if contract.TAG_OFFICE_DEVICE not in (node.get("tags") or []):
                    rc, out = self.tailnet(ctx, ["tag", "--node-id", str(node["id"])])
                    if rc != 0:
                        failure = self.generic_failure(rc, out, "Urządzenie biura (rola zmieniona w CRM)")
                        raise Rejected(failure.code, failure.message, failure.status)
                    record["devices"].setdefault(str(node["id"]), {"kind": None, "label": node.get("name") or "",
                                                                   "added_at": self.now_utc(), "method": "role"})
            if login not in self.users_doc()["users"]:
                panel = self.panel_account(login, record["full_name"])
        elif panel_before and not panel_after:
            # Office devices cannot be turned back into staff devices from the server: disconnect them.
            for node in mine:
                if contract.TAG_OFFICE_DEVICE in (node.get("tags") or []):
                    rc, _ = self.tailnet(ctx, ["revoke", "--node-id", str(node["id"])])
                    if rc == 0:
                        revoked.append(str(node["id"]))
                        record["devices"].pop(str(node["id"]), None)
            self.remove_panel_account(login)
        record.update({"role": role, "panel": panel_after})
        self.save_people(doc)
        self.refresh_snapshot(only=("nodes", "crm"))
        message = f"Rola zmieniona: {people.ROLE_LABELS[role]}."
        if panel is not None:
            message += " Przekaż osobie hasło startowe i kod do aplikacji — znikną z panelu po 10 minutach."
        if revoked:
            message += f" Odłączono urządzenia biura ({len(revoked)}): osoba doda je ponownie jako swoje urządzenia."
        return Outcome("ok", "role_set", message,
                       data={"person": {k: record[k] for k in ("login", "full_name", "role")}, "panel": panel,
                             "revoked": revoked, **self.urls()},
                       sensitive=panel is not None, audit_event="console.person.role",
                       audit_params={"login": login, "from": previous, "to": role, "nodes_revoked": revoked})

    def h_person_device_key(self, ctx: Context) -> Outcome:
        p = ctx.params
        doc, record = self.person(p["login"])
        if record.get("state") == "paused":
            return Outcome("rejected", "paused", "Osoba ma przerwę. Najpierw zakończ przerwę.")
        self.ensure_staff(ctx, record["login"])
        out = self.device_key(ctx, record["login"], bool(record.get("panel")), p["key_ttl"])
        doc, record = self.person(p["login"])
        self.record_key(record, out, p["device"], p["device_label"])
        self.save_people(doc)
        return Outcome("ok", "device_key", "Klucz urządzenia gotowy (jednorazowy). Przekaż go osobiście.",
                       data={"person": {k: record[k] for k in ("login", "full_name", "role", "panel")},
                             "device": p["device"], "device_label": p["device_label"], "key": self.key_data(out),
                             **self.urls()},
                       sensitive=True, audit_event="console.person.device",
                       audit_params={"login": record["login"], "action": "key", "device": p["device"],
                                     "key_ttl": p["key_ttl"], "key_id": out.get("key_id")})

    def h_person_device_approve(self, ctx: Context) -> Outcome:
        p = ctx.params
        doc, record = self.person(p["login"])
        if record.get("state") == "paused":
            return Outcome("rejected", "paused", "Osoba ma przerwę. Najpierw zakończ przerwę.")
        self.ensure_staff(ctx, record["login"])
        kind = "office-device" if record.get("panel") else "staff"
        rc, out = self.tailnet(ctx, ["approve", "--auth-id", p["auth_id"], "--login", record["login"], "--kind", kind])
        if rc == 26:
            return Outcome("rejected", "unknown_code", "Serwer nie zna tego kodu albo kod wygasł (ok. 15 minut). Na "
                                                       "urządzeniu stuknij „Log in” jeszcze raz i przepisz nowy kod.")
        if rc != 0 or not isinstance(out.get("node_id"), str):
            failure = self.generic_failure(rc, out, "Zatwierdzenie urządzenia")
            return failure
        doc, record = self.person(p["login"])
        record["devices"][out["node_id"]] = {"kind": p["device"], "label": p["device_label"],
                                             "added_at": self.now_utc(), "method": "approve"}
        waiting = record["waiting"]
        match = next((i for i, w in enumerate(waiting) if w.get("kind") == p["device"]), 0 if waiting else None)
        if match is not None:
            waiting.pop(match)
        self.save_people(doc)
        self.refresh_snapshot(only=("nodes",))
        name = out.get("name") or out["node_id"]
        return Outcome("ok", "device_approved", f"Urządzenie „{name}” jest w sieci biura.",
                       data={"person": {k: record[k] for k in ("login", "full_name", "role")}, "node_id": out["node_id"],
                             "name": out.get("name"), "device": p["device"]},
                       audit_event="console.person.device",
                       audit_params={"login": record["login"], "action": "approve", "device": p["device"],
                                     "node_id": out["node_id"]})

    def h_person_device_assign(self, ctx: Context) -> Outcome:
        p = ctx.params
        doc, record = self.person(p["login"])
        nodes = (self.refresh_snapshot(only=("nodes",)).get("nodes") or {}).get("items") or []
        node = next((n for n in nodes if isinstance(n, dict) and str(n.get("id")) == p["node_id"]), None)
        if node is None:
            return Outcome("rejected", "unknown_node", "Nie ma takiego urządzenia.")
        if people.is_server(node) or people.is_vendor(node):
            return Outcome("rejected", "not_assignable", "Tego urządzenia nie przypisuje się osobie.")
        doc = self.people_doc()
        owner = people.owner_of(node, doc)
        if owner is not None:
            return Outcome("rejected", "owned", "To urządzenie ma już właściciela.")
        user = node.get("user")
        if isinstance(user, str) and user not in (p["login"], people.TAGGED_USER):
            return Outcome("rejected", "other_user", "To urządzenie należy do innego loginu w sieci biura.")
        record = doc["people"][p["login"]]
        record["devices"][p["node_id"]] = {"kind": None, "label": node.get("name") or "", "added_at": self.now_utc(),
                                           "method": "assign"}
        self.save_people(doc)
        return Outcome("ok", "device_assigned", f"Urządzenie {node.get('name') or p['node_id']} przypisane: "
                                                f"{record['full_name']}.",
                       audit_event="console.person.device",
                       audit_params={"login": p["login"], "action": "assign", "node_id": p["node_id"]})

    def revoke_nodes(self, ctx: Context, node_ids: list[str]) -> tuple[list[str], list[str]]:
        done, failed = [], []
        for node_id in node_ids:
            rc, _ = self.tailnet(ctx, ["revoke", "--node-id", node_id])
            (done if rc in (0, 24) else failed).append(node_id)
        if done:
            self.forget_nodes(done)
        return done, failed

    def h_person_revoke(self, ctx: Context) -> Outcome:
        """Lost device, person leaving (everything at once) or a pause; results per system."""
        p = ctx.params
        login, mode = p["login"], p["mode"]
        doc, record = self.person(login, allow_removed=mode == "all")
        if record.get("state") == "removed" and not record.get("unfinished"):
            return Outcome("rejected", "removed", "Ta osoba nie ma już dostępu.")
        snap = self.refresh_snapshot(only=("nodes",))
        nodes = [n for n in (snap.get("nodes") or {}).get("items") or [] if isinstance(n, dict)]
        if not (snap.get("nodes") or {}).get("ok"):
            return Outcome("error", "nodes_failed", "Nie udało się odczytać urządzeń sieci biura. Spróbuj ponownie "
                                                    "za minutę; jeśli to się powtarza, użyj blokady i zgłoś to dostawcy.")
        mine = people.person_nodes(login, nodes, doc)
        if mode == "devices":
            owned = {str(n["id"]): n for n in mine}
            unknown = [n for n in p["node_ids"] if n not in owned]
            if unknown:
                return Outcome("rejected", "not_owned", "Wybrane urządzenie nie należy do tej osoby.")
            done, failed = self.revoke_nodes(ctx, p["node_ids"])
            steps = [{"system": "devices", "ok": not failed, "count": len(done),
                      "names": [owned[n].get("name") for n in done]}]
            status = "ok" if not failed else "error"
            message = (f"Odłączono urządzenia: {len(done)}." if not failed else
                       f"Odłączono {len(done)} z {len(p['node_ids'])} urządzeń. Spróbuj ponownie.")
            return Outcome(status, "devices_revoked" if not failed else "partial", message,
                           data={"mode": mode, "steps": steps, "person": record["full_name"]},
                           audit_event="console.person.revoke",
                           audit_params={"login": login, "mode": mode, "nodes": done, "failed": failed})
        if login == ctx.user:
            return Outcome("rejected", "self", "Nie możesz odebrać dostępu sobie. Poproś innego administratora.")
        if record.get("role") == "posel":
            return Outcome("rejected", "posel_locked", "Dostęp Posła blokuje tylko dostawca, na wniosek biura.")
        if record.get("panel") and not self.other_admins(login):
            return Outcome("rejected", "last_admin", "To ostatni administrator biura. Najpierw dodaj drugiego.")
        if mode == "pause":
            if record.get("state") == "paused":
                return Outcome("rejected", "paused", "Ta osoba ma już przerwę.")
            steps = []
            if record.get("crm_id"):
                rc, out = self.crm(ctx, "disable", "--id=" + record["crm_id"])
                steps.append({"system": "crm", "ok": rc == 0 and out.get("ok") is True,
                              "detail": None if rc == 0 else self.crm_failure(rc, out, "CRM").args[0]})
            if record.get("panel"):
                self.set_panel_enabled(login, False)
                steps.append({"system": "panel", "ok": True})
            doc, record = self.person(login)
            record.update({"state": "paused", "paused_at": self.now_utc(), "paused_by": ctx.user})
            self.save_people(doc)
            self.refresh_snapshot(only=("crm",))
            failed = [s["system"] for s in steps if not s["ok"]]
            return Outcome("ok" if not failed else "error", "paused" if not failed else "partial",
                           "Przerwa włączona: logowanie do CRM i panelu zablokowane, urządzenia zostają."
                           if not failed else "Przerwa włączona tylko częściowo. Spróbuj ponownie.",
                           data={"mode": mode, "steps": steps, "person": record["full_name"]},
                           audit_event="console.person.revoke",
                           audit_params={"login": login, "mode": mode, "failed": failed})
        # Everything at once: devices, CRM account, panel account; each system reported separately.
        steps = []
        tagged = [str(n["id"]) for n in mine if n.get("tags")]
        done, failed_nodes = self.revoke_nodes(ctx, tagged)
        try:
            self.drop_staff(ctx, login)  # the remaining (staff) nodes go with the Headscale user
            staff_ok = True
        except Rejected:
            staff_ok = False
        expired_ok = True
        for key in record.get("keys") or []:
            rc, _ = self.tailnet(ctx, ["expire-key", "--key-id", str(key.get("key_id"))])
            expired_ok = expired_ok and rc == 0
        devices_ok = not failed_nodes and staff_ok and expired_ok
        steps.append({"system": "devices", "ok": devices_ok, "count": len(mine)})
        crm_ok = True
        if record.get("crm_id"):
            rc, out = self.crm(ctx, "remove", "--id=" + record["crm_id"])
            crm_ok = (rc == 0 and out.get("ok") is True) or out.get("error") == "not_found"
            steps.append({"system": "crm", "ok": crm_ok,
                          "detail": None if crm_ok else self.crm_failure(rc, out, "CRM").args[0]})
        if record.get("panel") or login in self.users_doc()["users"]:
            self.remove_panel_account(login)
            steps.append({"system": "panel", "ok": True})
        unfinished = [name for name, ok in (("devices", devices_ok), ("crm", crm_ok)) if not ok]
        doc, record = self.person(login, allow_removed=True)
        record.update({"state": "removed", "removed_at": self.now_utc(), "removed_by": ctx.user,
                       "unfinished": unfinished, "waiting": [], "panel": False})
        if devices_ok:
            record.update({"devices": {}, "keys": []})
        self.save_people(doc)
        self.refresh_snapshot(only=("nodes", "staff", "crm"))
        return Outcome("ok" if not unfinished else "error", "removed" if not unfinished else "partial",
                       f"Dostęp odebrany: {record['full_name']}." if not unfinished else
                       "Dostęp odebrany tylko częściowo. Sprawdź listę i spróbuj ponownie.",
                       data={"mode": mode, "steps": steps, "person": record["full_name"], "login": login},
                       audit_event="console.person.revoke",
                       audit_params={"login": login, "mode": mode, "nodes": done, "unfinished": unfinished})

    def h_person_resume(self, ctx: Context) -> Outcome:
        login = ctx.params["login"]
        doc, record = self.person(login)
        if record.get("state") != "paused":
            return Outcome("rejected", "not_paused", "Ta osoba nie ma przerwy.")
        steps = []
        if record.get("crm_id"):
            rc, out = self.crm(ctx, "enable", "--id=" + record["crm_id"])
            steps.append({"system": "crm", "ok": rc == 0 and out.get("ok") is True,
                          "detail": None if rc == 0 else self.crm_failure(rc, out, "CRM").args[0]})
        if record.get("panel"):
            self.set_panel_enabled(login, True)
            steps.append({"system": "panel", "ok": True})
        failed = [s["system"] for s in steps if not s["ok"]]
        if not failed:
            record.update({"state": "active", "paused_at": None})
            self.save_people(doc)
        self.refresh_snapshot(only=("crm",))
        return Outcome("ok" if not failed else "error", "resumed" if not failed else "partial",
                       "Przerwa zakończona: logowanie znów działa." if not failed else
                       "Nie udało się zakończyć przerwy w każdym systemie. Spróbuj ponownie.",
                       data={"mode": "resume", "steps": steps, "person": record["full_name"]},
                       audit_event="console.person.resume", audit_params={"login": login, "failed": failed})

    # --- handlers: console accounts --------------------------------------------------------------------
    def _new_account(self, login: str, display_name: str, password_hash: str, must_change: bool,
                     kind: str = "admin") -> str:
        doc = self.users_doc()
        secret = self.new_seed(login)
        self.unlink_quiet(self.auth_path(login, "fail"))
        now = self.now_utc()
        doc["users"][login] = {"display_name": display_name, "kind": kind, "enabled": True, "created_at": now,
                               "password": password_hash, "password_set_at": now, "must_change": must_change}
        self.save_users(doc)
        return secret

    def h_user_reset_totp(self, ctx: Context) -> Outcome:
        login = ctx.params["login"]
        if login not in self.users_doc()["users"]:
            return Outcome("rejected", "unknown_login", f"Konto {login} nie istnieje.")
        secret = self.new_seed(login)
        self.unlink_quiet(self.auth_path(login, "fail"))
        return Outcome("ok", "totp_reset", f"Nowy kod TOTP dla {login}. Stary kod przestał działać.",
                       data={"login": login, "totp_secret": secret,
                             "otpauth_uri": crypto.otpauth_uri(secret, login, self.issuer)},
                       sensitive=True, audit_event="console.user.reset_totp", audit_params={"login": login})

    def h_user_password(self, ctx: Context) -> Outcome:
        login = ctx.params["login"]
        doc = self.users_doc()
        user = doc["users"].get(login)
        if not isinstance(user, dict):
            return Outcome("rejected", "unknown_login", f"Konto {login} nie istnieje.")
        self_change = login == ctx.user
        user["password"] = ctx.params["scrypt"]
        user["password_set_at"] = self.now_utc()
        user["must_change"] = not self_change
        self.save_users(doc)
        message = "Hasło zmienione." if self_change else \
            f"Hasło konta {login} ustawione; przy pierwszym logowaniu trzeba będzie je zmienić."
        return Outcome("ok", "password_set", message, audit_event="console.user.password",
                       audit_params={"login": login, "self": self_change})

    def h_login(self, ctx: Context) -> Outcome:
        user = self.users_doc()["users"].get(ctx.user) or {}
        return Outcome("ok", "logged_in", "Zalogowano.",
                       data={"login": ctx.user, "display_name": user.get("display_name"),
                             "must_change": bool(user.get("must_change"))},
                       audit_event="console.login", audit_params={})

    def h_contacts_set(self, ctx: Context) -> Outcome:
        location = self.p(contract.INCIDENT_CONTACTS)
        if not os.path.isdir(os.path.dirname(location)):
            return Outcome("error", "precondition", "Brak katalogu danych biura na serwerze. Zgłoś to dostawcy.")
        doc = {"v": 1, "updated_at": self.now_utc(), **ctx.params}
        self.write_console_file(location, doc)
        return Outcome("ok", "contacts_set", "Kontakty do zgłaszania incydentów zapisane.",
                       audit_event="console.contacts.set", audit_params=self.safe_params("contacts.set", ctx.params))

    def h_setup(self, ctx: Context) -> Outcome:
        if contract.TAG_OFFICE_DEVICE not in ctx.tags:
            return Outcome("rejected", "not_office_device",
                           "Pierwsze konto można założyć tylko z urządzenia biura (tag:office-device).")
        if ctx.user != ctx.params["login"]:
            return Outcome("rejected", "bad_actor", "Login w żądaniu nie zgadza się z zakładanym kontem.")
        doc = self.users_doc()
        if store.regular_active_users(doc["users"]):
            return Outcome("rejected", "already_configured", "Panel ma już konto administratora. Zaloguj się.")
        if ctx.params["login"] in doc["users"]:
            return Outcome("rejected", "exists", "Konto o tym loginie już istnieje.")
        location = self.p(contract.SETUP_CODE_FILE)
        record = store.read_json(location)
        if not isinstance(record, dict) or not isinstance(record.get("scrypt"), str):
            return Outcome("rejected", "no_setup_code", "Brak ważnego kodu konfiguracji. Poproś dostawcę o nowy kod.")
        try:
            expired = validate.parse_utc(record.get("expires_at", "")) <= self.clock()
        except (TypeError, ValueError):
            expired = True
        if expired:
            self.unlink_quiet(location)
            return Outcome("rejected", "setup_code_expired", "Kod konfiguracji wygasł. Poproś dostawcę o nowy kod.")
        if not crypto.scrypt_verify(crypto.normalize_setup_code(ctx.auth["code"]), record["scrypt"]):
            failures = int(record.get("failures", 0)) + 1
            if failures >= SETUP_FAIL_LIMIT:
                self.unlink_quiet(location)
                return Outcome("rejected", "setup_code_destroyed",
                               "Zbyt wiele błędnych kodów — kod konfiguracji unieważniony. Poproś dostawcę o nowy.")
            record["failures"] = failures
            self.write_root_file(location, store.dump_json(record))
            return Outcome("rejected", "bad_setup_code", "Kod konfiguracji jest nieprawidłowy.")
        self.unlink_quiet(location)
        login = ctx.params["login"]
        secret = self._new_account(login, ctx.params["display_name"], ctx.params["scrypt"], False)
        # The first administrator is a person too and owns the office device the account was made on
        # (handover P7); the CRM account is added from „Osoby” later.
        doc = self.people_doc()
        doc["people"][login] = self.new_person(login, ctx.params["display_name"], None, "administrator", True, None,
                                               ctx.user)
        if ctx.node_id:
            doc["people"][login]["devices"][ctx.node_id] = {"kind": None, "label": ctx.node or "",
                                                            "added_at": self.now_utc(), "method": "setup"}
        self.save_people(doc)
        return Outcome("ok", "setup_done", "Konto administratora utworzone. Zeskanuj kod QR w aplikacji "
                                           "uwierzytelniającej i zaloguj się.",
                       data={"login": login, "totp_secret": secret,
                             "otpauth_uri": crypto.otpauth_uri(secret, login, self.issuer)},
                       sensitive=True, audit_event="console.user.setup", audit_params={"login": login})

    # --- prune ------------------------------------------------------------------------------------------
    def prune(self) -> int:
        problems = layout_problems()
        if problems:
            raise Fatal("spool layout does not match the contract: " + "; ".join(problems), EXIT_PRECOND)
        now = self.clock()
        retention = contract.ARCHIVE_RETENTION_DAYS * 86400
        with FileLock(self.p(contract.EXEC_LOCK)):
            results = self.p(contract.REQUESTS_RESULTS)
            for name in sorted(os.listdir(results)):
                location = os.path.join(results, name)
                result = store.read_json(location) if name.endswith(".json") else None
                if not isinstance(result, dict):
                    try:
                        if now - os.lstat(location).st_mtime > contract.SENSITIVE_RESULT_TTL_SECONDS:
                            self.unlink_quiet(location)
                    except FileNotFoundError:
                        pass
                    continue
                try:
                    age = now - validate.parse_utc(result.get("ts", ""))
                except (TypeError, ValueError):
                    age = now - os.lstat(location).st_mtime
                if result.get("sensitive") and age >= contract.SENSITIVE_RESULT_TTL_SECONDS:
                    self.remove_recovery_files(result)
                    self.unlink_quiet(location)
                elif age >= retention:
                    self.unlink_quiet(location)
            for directory in (self.p(contract.REQUESTS_ARCHIVE),):
                for name in os.listdir(directory):
                    location = os.path.join(directory, name)
                    try:
                        if now - os.lstat(location).st_mtime >= retention:
                            self.unlink_quiet(location)
                    except FileNotFoundError:
                        pass
            incoming = self.p(contract.REQUESTS_INCOMING)
            for name in os.listdir(incoming):
                location = os.path.join(incoming, name)
                try:
                    if name.endswith(".json.tmp") and now - os.lstat(location).st_mtime > 600:
                        self.unlink_quiet(location)
                except FileNotFoundError:
                    pass
            self.prune_recovery_dir(now)
        return EXIT_OK

    def remove_recovery_files(self, result: dict) -> None:
        if result.get("type") != "recovery.generate" or not isinstance(result.get("data"), dict):
            return
        recovery_dir = self.p(contract.RECOVERY_DIR)
        for key in ("file", "card"):
            name = result["data"].get(key)
            if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9._-]{1,200}", name) and not name.startswith("."):
                self.unlink_quiet(os.path.join(recovery_dir, name))

    def prune_recovery_dir(self, now: float) -> None:
        """Packs never outlive the sensitive-result TTL, even if their result is gone."""
        recovery_dir = self.p(contract.RECOVERY_DIR)
        try:
            names = os.listdir(recovery_dir)
        except FileNotFoundError:
            return
        for name in names:
            location = os.path.join(recovery_dir, name)
            try:
                st = os.lstat(location)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(st.st_mode) and now - st.st_mtime > contract.SENSITIVE_RESULT_TTL_SECONDS + 300:
                self.unlink_quiet(location)

    # --- snapshot -------------------------------------------------------------------------------------
    def refresh_snapshot(self, only: tuple[str, ...] | None = None) -> dict:
        """Rewrite snapshot.json; `only` refreshes the named sections and keeps the others.

        A full refresh (maintenance timer, every minute) asks the CRM at most every
        CRM_SNAPSHOT_SECONDS; requests that change accounts refresh the crm section at once.
        After a successful node list, the people registry learns which person's key a new
        node used and forgets nodes that no longer exist."""
        location = self.p(contract.CONSOLE_SNAPSHOT)
        previous = store.read_json(location)
        previous = previous if isinstance(previous, dict) else {}
        now = self.now_utc()
        snapshot: dict[str, Any] = {"v": 1, "ts": now}

        def section(key: str, loader: Callable[[], Any]) -> None:
            try:
                data = loader()
                snapshot[key] = {"ok": True, "ts": now, **data}
            except Rejected as exc:
                old = previous.get(key) if isinstance(previous.get(key), dict) else {}
                snapshot[key] = {**old, "ok": False, "error": exc.code, "checked_at": now}

        def nodes() -> dict:
            rc, out, _ = self.run_tool(contract.CLI_TAILNET, ["nodes", "--json"], timeout=60)
            if rc != 0 or not isinstance(out, dict) or not isinstance(out.get("nodes"), list):
                raise Rejected("nodes_failed", "nodes")
            keep = ("id", "name", "user", "tags", "ip4", "ip6", "online", "last_seen", "expiry", "auth_key_id")
            return {"items": [{k: n.get(k) for k in keep} for n in out["nodes"] if isinstance(n, dict)]}

        def staff() -> dict:
            return {"items": self.staff_list()}

        def crm() -> dict:
            return self.crm_list()

        def recent(old: Any) -> bool:
            if not isinstance(old, dict) or not old.get("ok"):
                return False
            try:
                return self.clock() - validate.parse_utc(old.get("ts", "")) < CRM_SNAPSHOT_SECONDS
            except (TypeError, ValueError):
                return False

        for key, loader in (("nodes", nodes), ("staff", staff), ("crm", crm)):
            if only is not None:
                refresh = key in only
            else:
                refresh = key != "crm" or not recent(previous.get("crm"))
            if refresh:
                section(key, loader)
            elif isinstance(previous.get(key), dict):
                snapshot[key] = previous[key]
        self.write_console_file(location, snapshot)
        if snapshot.get("nodes", {}).get("ok") and (only is None or "nodes" in only):
            self.reconcile_people(snapshot["nodes"]["items"])
        return snapshot

    def crm_section(self, refresh: bool = False) -> dict:
        """crm section of the snapshot (accounts, resend, posel_configured); `refresh` asks the CRM now."""
        snap = self.refresh_snapshot(only=("crm",)) if refresh else store.read_json(self.p(contract.CONSOLE_SNAPSHOT))
        section = snap.get("crm") if isinstance(snap, dict) else None
        return section if isinstance(section, dict) else {}

    def reconcile_people(self, nodes: list[dict]) -> None:
        doc = self.people_doc()
        now = self.clock()
        by_key = {str(n.get("auth_key_id")): n for n in nodes if n.get("auth_key_id")}
        existing = {str(n.get("id")) for n in nodes}
        changed = False
        for person in doc["people"].values():
            kept = []
            for key in person["keys"]:
                node = by_key.get(str(key.get("key_id")))
                if node is not None:
                    person["devices"][str(node["id"])] = {"kind": key.get("kind"), "label": key.get("label") or "",
                                                          "added_at": self.now_utc(), "method": "key"}
                    changed = True
                    continue
                try:
                    expired = validate.parse_utc(key.get("expires_at") or "") <= now
                except ValueError:
                    expired = True
                if expired:
                    changed = True
                    continue
                kept.append(key)
            person["keys"] = kept
            for node_id in [n for n in person["devices"] if n not in existing]:
                del person["devices"][node_id]
                changed = True
        if changed:
            self.save_people(doc)

    def snapshot(self) -> int:
        problems = layout_problems()
        if problems:
            raise Fatal("spool layout does not match the contract: " + "; ".join(problems), EXIT_PRECOND)
        with FileLock(self.p(contract.EXEC_LOCK)):  # the people registry is written by requests too
            self.refresh_snapshot()
        return EXIT_OK

    # --- bootstrap: setup code and emergency account -----------------------------------------------------
    def setup_code(self, actor: dict) -> dict:
        if store.regular_active_users(self.users_doc()["users"]):
            raise Fatal("the console already has an administrator account; setup codes are only for the first "
                        "account", EXIT_PRECOND)
        code = crypto.new_setup_code()
        expires = validate.format_utc(self.clock() + contract.SETUP_CODE_TTL_HOURS * 3600)
        self.write_root_file(self.p(contract.SETUP_CODE_FILE),
                             store.dump_json({"scrypt": crypto.scrypt_hash(code), "expires_at": expires,
                                              "failures": 0, "created_at": self.now_utc()}))
        self.audit("console.user.setup_code", actor, {"expires_at": expires})
        return {"code": code, "expires_at": expires}

    def recovery_reset(self, actor: dict) -> dict:
        """Vendor, break-glass: the office lost its confirmed pack; allow generating a new one."""
        previous = self.recovery_state()
        self.unlink_quiet(self.p(contract.RECOVERY_STATE_FILE))
        self.audit("console.recovery.reset", actor, {"previous_state": previous.get("state") or "none"})
        return {"previous_state": previous.get("state")}

    def emergency_credentials(self, actor: dict) -> dict:
        login = contract.EMERGENCY_LOGIN
        password = crypto.new_password()
        secret = self._new_account(login, "Konto awaryjne (pakiet odzyskiwania)", crypto.scrypt_hash(password),
                                   False, kind="emergency")
        self.unlink_quiet(self.auth_path(login, "step"))
        self.audit("console.user.emergency_rotate", actor, {"login": login})
        return {"login": login, "password": password, "totp_secret": secret,
                "otpauth_uri": crypto.otpauth_uri(secret, login, self.issuer)}


# --- CLI ------------------------------------------------------------------------------------------
def _actor_arg(raw: str | None, default: dict) -> dict:
    if raw is None:
        return default
    try:
        actor = json.loads(raw)
    except ValueError as exc:
        raise Fatal("--actor is not JSON", EXIT_ARGS) from exc
    if not isinstance(actor, dict) or not isinstance(actor.get("kind"), str) or not isinstance(actor.get("id"), str):
        raise Fatal("--actor must be an object with kind and id", EXIT_ARGS)
    return actor


def _default_cli_actor() -> dict:
    sudo_user = os.environ.get("SUDO_USER", "")
    if re.fullmatch(r"v-[a-z][a-z0-9-]{1,20}", sudo_user):  # contract: legatto_vendor_login_regex
        return {"kind": "vendor", "id": sudo_user}
    return {"kind": "system", "id": contract.CLI_CONSOLE_EXEC}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=contract.CLI_CONSOLE_EXEC, description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_process = sub.add_parser("process", help="process requests in incoming/ (legatto-console-exec.service)")
    p_process.add_argument("--once", action="store_true", help="one pass over the files present now")
    sub.add_parser("prune", help="delete expired sensitive results, old archive entries and stale temp files")
    sub.add_parser("snapshot", help="refresh snapshot.json (tailnet nodes, staff list) for the panel")
    p_setup = sub.add_parser("setup-code", help="issue a one-time code for creating the first console account (P7)")
    p_setup.add_argument("--json", action="store_true")
    p_setup.add_argument("--actor", default=None)
    p_reset = sub.add_parser("recovery-reset",
                             help="vendor (break-glass): forget the confirmed recovery pack so the office can make a new one")
    p_reset.add_argument("--actor", default=None)
    p_emergency = sub.add_parser("emergency-credentials",
                                 help="rotate the emergency account and print it for legatto-recovery-pack")
    p_emergency.add_argument("--json", action="store_true")
    p_emergency.add_argument("--actor", default=None)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return EXIT_ARGS if exc.code not in (0, None) else EXIT_OK
    try:
        if os.geteuid() != 0:
            raise Fatal("must run as root", EXIT_PRECOND)
        executor = Executor()
        if args.cmd == "process":
            return executor.process(once=args.once)
        if args.cmd == "prune":
            return executor.prune()
        if args.cmd == "snapshot":
            return executor.snapshot()
        if args.cmd == "setup-code":
            actor = _actor_arg(args.actor, _default_cli_actor())
            with FileLock(executor.p(contract.EXEC_LOCK)):
                result = executor.setup_code(actor)
            if args.json:
                print(json.dumps(result))
            else:
                print(f"Kod konfiguracji panelu: {result['code']} (ważny do {executor.local_time(result['expires_at'])}).")
                print("Biuro wpisuje go na stronie /console/ z urządzenia biura. Kod jest jednorazowy.")
            return EXIT_OK
        if args.cmd == "recovery-reset":
            actor = _actor_arg(args.actor, _default_cli_actor())
            with FileLock(executor.p(contract.EXEC_LOCK)):
                result = executor.recovery_reset(actor)
            print(f"Stan pakietu odzyskiwania wyczyszczony (był: {result['previous_state'] or 'brak'}). "
                  "Biuro może wygenerować nowy pakiet w panelu.")
            return EXIT_OK
        if args.cmd == "emergency-credentials":
            if not args.json:
                raise Fatal("emergency-credentials prints secrets only with --json (for legatto-recovery-pack)",
                            EXIT_ARGS)
            actor = _actor_arg(args.actor, {"kind": "system", "id": contract.CLI_RECOVERY_PACK})
            if lock_held_by_ancestor():
                print(json.dumps(executor.emergency_credentials(actor)))
            else:
                with FileLock(executor.p(contract.EXEC_LOCK)):
                    print(json.dumps(executor.emergency_credentials(actor)))
            return EXIT_OK
    except Fatal as exc:
        log(str(exc))
        return exc.code
    except Exception as exc:  # noqa: BLE001
        log(f"unexpected error: {type(exc).__name__}: {exc}")
        return EXIT_ERR
    return EXIT_ARGS


if __name__ == "__main__":
    sys.exit(main())
