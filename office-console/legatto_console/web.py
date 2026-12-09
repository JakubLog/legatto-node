"""office-console: the office admin panel on admin.app.<domain>/console/ (CONTRACT §4.3).

Runs as the unprivileged user legatto-console behind Caddy on the unix socket
/run/legatto/office-console.sock (socket activation, legatto-console.socket).
It reads status files and writes request files; it cannot change anything by
itself. Login: scrypt password checked here, TOTP checked by the root
executor (console.login). Every state change is a spool request carrying a
fresh TOTP code. Sessions end after 5 minutes without activity (the page
script logs out at 5 minutes; the server allows a short grace for its pings).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import hmac
import http.server
import io
import json
import os
import re
import secrets
import shutil
import socket
import socketserver
import stat
import sys
import threading
import time
import urllib.parse
import zipfile
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Callable

from . import assets, contract, crypto, data, pages, people, store, validate
from .validate import Invalid

BASE = pages.BASE
SESSION_COOKIE = "__Host-lgc"
PRE_COOKIE = "__Host-lgc_pre"
IDLE_LOGOUT_SECONDS = 5 * 60  # the page logs out after this much inactivity (bank-style)
SESSION_IDLE_SECONDS = IDLE_LOGOUT_SECONDS + 30  # server side; the page pings at most every 30 s
SESSION_MAX_SECONDS = 8 * 3600
SESSION_LIMIT = 200
LOGIN_FAIL_LIMIT = 5
LOGIN_FAIL_WINDOW = 15 * 60
MAX_BODY = 64 * 1024
PASSWORD_MIN = 12
PASSWORD_MAX = 256
OWNED_REQUEST_TTL = 30 * 60
ULID = r"[0-9A-Z]{26}"
BACK_RE = re.compile(r"(start/[a-z]+|[a-z-]+(/[a-z0-9.-]{1,41}){0,3})")
SECURITY_HEADERS = (
    ("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; "
                                "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    # Not no-referrer: with it browsers send `Origin: null` on every form POST (Fetch spec,
    # serialized origin for non-CORS requests) and same_origin() refuses all of them.
    # same-origin sends nothing to other sites either.
    ("Referrer-Policy", "same-origin"),
    ("Cache-Control", "no-store"),
    ("Pragma", "no-cache"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    ("Strict-Transport-Security", "max-age=31536000"),
)
# Successful requests whose result page is replaced by a redirect (route, flash shown there).
REDIRECT_ON_OK = {"recovery.confirm": "odzyskiwanie", "console.onboarding": "", "lockdown.enable": "bezpieczenstwo",
                  "lockdown.disable": "bezpieczenstwo"}
# Successful requests that only change a list: back to the page they came from, with a flash.
REDIRECT_BACK_ON_OK = ("person.import", "person.device.assign", "device.revoke", "contacts.set")
# Routes available before the first-run guide is finished.
ONBOARDING_OPEN = re.compile(r"/(start(/[a-z]+)?|moje-konto|odzyskiwanie(/pakiet|/kod)?|bezpieczenstwo(/czarna-skrzynka)?"
                             r"|osoby(/.*)?|zadania/.*|ping)")
LOGIN_PATH = r"[a-z][a-z0-9.-]{1,40}"
PERSON_ACTIONS = ("link", "crm", "haslo", "kod", "rola", "2fa")


def log(message: str) -> None:
    print(f"office-console: {message}", file=sys.stderr, flush=True)


# --- HTTP plumbing -----------------------------------------------------------------------------
@dataclass
class Request:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes = b""
    ip: str = ""

    @property
    def cookies(self) -> dict[str, str]:
        result = {}
        for part in self.headers.get("cookie", "").split(";"):
            if "=" in part:
                key, value = part.strip().split("=", 1)
                result.setdefault(key, value)
        return result

    @property
    def query(self) -> dict[str, str]:
        parsed = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=20)
        return {k: v[0] for k, v in parsed.items()}

    def form(self) -> dict[str, str]:
        if not self.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
            raise Invalid("bad_form", "Nieobsługiwany format formularza.")
        try:
            parsed = urllib.parse.parse_qs(self.body.decode("utf-8"), keep_blank_values=True, max_num_fields=200)
        except (UnicodeDecodeError, ValueError) as exc:
            raise Invalid("bad_form", "Niepoprawny formularz.") from exc
        return {k: v[0] for k, v in parsed.items()}


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    content_type: str = "text/html; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)
    file: BinaryIO | None = None  # streamed instead of body (large downloads); closed by the server
    length: int = 0

    @classmethod
    def redirect(cls, location: str, status: int = 303) -> "Response":
        return cls(status, b"", "text/plain; charset=utf-8", [("Location", location)])


# --- sessions --------------------------------------------------------------------------------------
@dataclass
class Session:
    login: str
    display_name: str
    ip: str
    csrf: str
    created: float
    last_seen: float
    must_change: bool = False
    requests: dict[str, tuple[str, float, str | None]] = field(default_factory=dict)  # id -> (type, submitted, back)
    secrets: dict[str, dict] = field(default_factory=dict)  # id -> values shown once (temporary passwords)
    flash: list[tuple[str, str]] = field(default_factory=list)
    wizard: dict[str, Any] = field(default_factory=dict)  # answers of „Dodaj osobę” until the request is sent


class Sessions:
    def __init__(self, clock: Callable[[], float]):
        self.clock = clock
        self.lock = threading.Lock()
        self.items: dict[str, Session] = {}

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    def create(self, login: str, display_name: str, ip: str, must_change: bool) -> tuple[str, Session]:
        token = secrets.token_urlsafe(32)
        now = self.clock()
        session = Session(login, display_name, ip, secrets.token_urlsafe(32), now, now, must_change)
        with self.lock:
            self._purge(now)
            if len(self.items) >= SESSION_LIMIT:
                oldest = min(self.items, key=lambda k: self.items[k].last_seen)
                del self.items[oldest]
            self.items[self._key(token)] = session
        return token, session

    def get(self, token: str | None, ip: str) -> Session | None:
        if not token or len(token) > 100:
            return None
        now = self.clock()
        with self.lock:
            self._purge(now)
            session = self.items.get(self._key(token))
            if session is None:
                return None
            if session.ip != ip:  # tailnet addresses are stable per device; a new address means a new login
                del self.items[self._key(token)]
                return None
            session.last_seen = now
            return session

    def destroy(self, token: str | None) -> None:
        if token:
            with self.lock:
                self.items.pop(self._key(token), None)

    def destroy_user(self, login: str) -> None:
        with self.lock:
            for key in [k for k, s in self.items.items() if s.login == login]:
                del self.items[key]

    def destroy_all(self) -> None:
        with self.lock:
            self.items.clear()

    def _purge(self, now: float) -> None:
        for key in [k for k, s in self.items.items()
                    if now - s.last_seen > SESSION_IDLE_SECONDS or now - s.created > SESSION_MAX_SECONDS]:
            del self.items[key]


class Throttle:
    """Failed attempts per key (client address) in a sliding window."""

    def __init__(self, clock: Callable[[], float]):
        self.clock = clock
        self.lock = threading.Lock()
        self.failures: dict[str, list[float]] = {}

    def blocked(self, *keys: str) -> bool:
        now = self.clock()
        with self.lock:
            for key in keys:
                recent = [t for t in self.failures.get(key, []) if now - t < LOGIN_FAIL_WINDOW]
                self.failures[key] = recent
                if len(recent) >= LOGIN_FAIL_LIMIT:
                    return True
        return False

    def fail(self, *keys: str) -> None:
        now = self.clock()
        with self.lock:
            for key in keys:
                self.failures.setdefault(key, []).append(now)
            if len(self.failures) > 10000:
                self.failures.clear()


# --- the application -------------------------------------------------------------------------------
@dataclass
class Config:
    host: str
    title: str
    tz: str
    crm_host: str = ""
    slug: str = ""
    submit_wait: float = 15.0
    setup_wait: float = 60.0
    require_surface: bool = True

    @classmethod
    def from_office_env(cls) -> "Config":
        env = store.office_env()
        host = env.get("LEGATTO_HOST_ADMIN", "")
        if not host:
            raise SystemExit("office-console: LEGATTO_HOST_ADMIN missing in office.env")
        return cls(host=host.lower(), title=env.get("LEGATTO_OFFICE_TITLE") or env.get("LEGATTO_SLUG") or "Legatto",
                   tz=env.get("LEGATTO_TZ") or contract.TIMEZONE, crm_host=env.get("LEGATTO_HOST_CRM", "").lower(),
                   slug=env.get("LEGATTO_SLUG", ""))


class App:
    def __init__(self, config: Config, clock: Callable[[], float] = time.time):
        self.config = config
        self.clock = clock
        self.sessions = Sessions(clock)
        self.throttle = Throttle(clock)
        self.get_routes: dict[str, Callable[[Request, Session], Response]] = {
            "/": self.page_dashboard,
            "/osoby": self.page_people,
            "/osoby/urzadzenia": self.page_people_devices,
            "/osoby/byle": self.page_people_former,
            "/osoby/dodaj": self.page_wizard,
            "/osoby/polacz": self.page_import,
            "/aktualizacje": self.page_releases,
            "/dostep": self.page_access,
            "/funkcje": self.page_features,
            "/odzyskiwanie": self.page_backup,
            "/odzyskiwanie/pakiet": self.page_recovery,
            "/odzyskiwanie/kod": self.page_recovery_code,
            "/moje-konto": self.page_my_account,
            "/bezpieczenstwo": self.page_security,
            "/bezpieczenstwo/czarna-skrzynka": self.page_blackbox_confirm,
            "/start": self.page_onboarding_start,
        }
        self.actions: dict[str, tuple[Callable[[dict, Session], tuple[str, dict, dict]], str]] = {
            "/aktualizacje/autosecurity": (self.act_autosecurity, "aktualizacje"),
            "/aktualizacje/zatwierdz": (self.act_approve, "aktualizacje"),
            "/aktualizacje/odrzuc": (self.act_reject, "aktualizacje"),
            "/aktualizacje/wycofaj": (self.act_rollback, "aktualizacje"),
            "/dostep/otworz": (self.act_bg_enable, "dostep"),
            "/dostep/zamknij": (self.act_bg_disable, "dostep"),
            "/funkcje": (self.act_feature, "funkcje"),
            "/osoby/dodaj/utworz": (self.act_person_add, "osoby/dodaj"),
            "/osoby/polacz": (self.act_person_import, "osoby"),
            "/osoby/crm": (self.act_person_crm_create, "osoby"),
            "/osoby/link": (self.act_person_crm_link, "osoby"),
            "/osoby/reset-2fa": (self.act_person_reset_mfa, "osoby"),
            "/osoby/rola": (self.act_person_role, "osoby"),
            "/osoby/klucz": (self.act_person_key, "osoby"),
            "/osoby/zatwierdz": (self.act_person_approve, "osoby"),
            "/osoby/przypisz": (self.act_person_assign, "osoby/urzadzenia"),
            "/osoby/odbierz": (self.act_person_revoke, "osoby"),
            "/osoby/wznow": (self.act_person_resume, "osoby"),
            "/osoby/odlacz": (self.act_revoke, "osoby/urzadzenia"),
            "/osoby/haslo-startowe": (self.act_user_temp_password, "osoby"),
            "/osoby/kod": (self.act_user_reset_totp, "osoby"),
            "/moje-konto/haslo": (self.act_password, "moje-konto"),
            "/moje-konto/kod": (self.act_own_totp, "moje-konto"),
            "/odzyskiwanie": (self.act_recovery, "odzyskiwanie/pakiet"),
            "/odzyskiwanie/potwierdz": (self.act_recovery_confirm, "odzyskiwanie/pakiet"),
            "/bezpieczenstwo/kontakty": (self.act_contacts, "bezpieczenstwo"),
            "/bezpieczenstwo/blokada": (self.act_lockdown_enable, "bezpieczenstwo"),
            "/bezpieczenstwo/odblokuj": (self.act_lockdown_disable, "bezpieczenstwo"),
            "/bezpieczenstwo/czarna-skrzynka": (self.act_blackbox, "bezpieczenstwo/czarna-skrzynka"),
            "/eksport": (self.act_export, "odzyskiwanie"),
            "/start/zakoncz": (self.act_onboarding, "start/koniec"),
        }

    # --- entry point ---------------------------------------------------------------------------------
    def handle(self, req: Request) -> Response:
        try:
            response = self._handle(req)
        except Exception as exc:  # noqa: BLE001 - never leak a traceback to the browser
            log(f"internal error on {req.method} {req.path.split('?')[0][:80]}: {type(exc).__name__}: {exc}")
            response = Response(500, self.view().error("Błąd", "Błąd wewnętrzny panelu.").encode())
        response.headers.extend(SECURITY_HEADERS)
        return response

    def _handle(self, req: Request) -> Response:
        host = req.headers.get("host", "").split(":")[0].lower()
        forwarded_host = req.headers.get("x-forwarded-host", host).split(":")[0].lower()
        if host != self.config.host or forwarded_host != self.config.host:
            return Response(421, b"Misdirected request", "text/plain; charset=utf-8")
        if self.config.require_surface and req.headers.get("x-legatto-surface") != "admin":
            return Response(403, b"Forbidden", "text/plain; charset=utf-8")
        forwarded = req.headers.get("x-forwarded-for", "")
        try:
            req.ip = validate.tailnet_ip(forwarded.split(",")[-1].strip())
        except Invalid:
            return Response(403, "Panel jest dostępny tylko z urządzeń w tailnecie.".encode(),
                            "text/plain; charset=utf-8")
        path = urllib.parse.urlsplit(req.path).path
        if path == BASE:
            return Response.redirect(BASE + "/", 308)
        if not path.startswith(BASE + "/"):
            return Response(404, b"Not found", "text/plain; charset=utf-8")
        route = path[len(BASE):]
        static = self.static(route)
        if static is not None:
            return static if req.method in ("GET", "HEAD") else Response(405, b"Method not allowed",
                                                                          "text/plain; charset=utf-8")
        lockdown = data.status("lockdown") or {}
        if lockdown.get("mode") == "blackbox":  # black box: nobody signs in, every session ends
            self.sessions.destroy_all()
            return Response(503, self.view().blackbox_screen(lockdown).encode("utf-8"),
                            headers=[("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; "
                                                    "Max-Age=0")])
        if req.method in ("GET", "HEAD"):
            return self.get(req, route)
        if req.method == "POST":
            return self.post(req, route)
        return Response(405, b"Method not allowed", "text/plain; charset=utf-8", [("Allow", "GET, HEAD, POST")])

    @staticmethod
    def static(route: str) -> Response | None:
        if route == "/static/app.css":
            return Response(200, assets.CSS.encode(), "text/css; charset=utf-8")
        if route == "/static/app.js":
            return Response(200, assets.JS.encode(), "text/javascript; charset=utf-8")
        return None

    def view(self, session: Session | None = None) -> pages.View:
        if session is None:
            return pages.View(self.config.tz, self.config.title)
        flash, session.flash = session.flash, []
        doc = data.people_doc()
        me = doc["people"].get(session.login) or {}
        update = data.status("update") or {}
        waiting = sum(len(p.get("waiting") or []) for p in people.active(doc).values())
        alerts = {"recovery_missing": self.recovery_state().get("state") != "confirmed",
                  "people_waiting": f"{waiting} urządzenie" if waiting == 1 else f"{waiting} urządzenia" if waiting else "",
                  "release_waiting": any(isinstance(p, dict) and p.get("state") == "waiting-approval"
                                         for p in update.get("pending") or [])}
        return pages.View(self.config.tz, self.config.title, session.login, session.display_name, session.csrf, flash,
                          crm_url=f"https://{self.config.crm_host}/" if self.config.crm_host else None,
                          lockdown=data.status("lockdown"), onboarding_done=self.onboarding_done(),
                          idle_seconds=IDLE_LOGOUT_SECONDS, alerts=alerts,
                          role_label=people.ROLE_LABELS.get(me.get("role"), "") if me.get("state") != "removed" else "")

    @staticmethod
    def onboarding_done() -> bool:
        return isinstance(store.read_json(contract.path(contract.ONBOARDING_FILE)), dict)

    @staticmethod
    def recovery_state() -> dict:
        doc = store.read_json(contract.path(contract.RECOVERY_STATE_FILE))
        return doc if isinstance(doc, dict) else {}

    def html(self, body: str, status: int = 200, headers: list | None = None) -> Response:
        return Response(status, body.encode("utf-8"), headers=headers or [])

    def session(self, req: Request) -> Session | None:
        session = self.sessions.get(req.cookies.get(SESSION_COOKIE), req.ip)
        if session is None:
            return None
        user = store.load_users().get(session.login)
        if not isinstance(user, dict) or not user.get("enabled"):
            self.sessions.destroy_user(session.login)  # account removed or disabled meanwhile
            return None
        return session

    @staticmethod
    def back_param(value: str | None) -> str | None:
        return value if isinstance(value, str) and BACK_RE.fullmatch(value) else None

    # --- GET -------------------------------------------------------------------------------------------
    def get(self, req: Request, route: str) -> Response:
        if route == "/logowanie":
            return self.page_login(req)
        if route == "/konfiguracja":
            return self.page_setup(req)
        session = self.session(req)
        if route == "/ping":
            return Response(204 if session else 401, b"", "text/plain; charset=utf-8")
        if session is None:
            return Response.redirect(BASE + "/logowanie")
        match = re.fullmatch(rf"/zadania/({ULID})", route)
        if match:
            return self.page_result(session, match.group(1))
        match = re.fullmatch(rf"/zadania/({ULID})/plik/(file|card|zip)", route)
        if match:
            return self.download(session, match.group(1), match.group(2))
        if session.must_change and route != "/moje-konto":
            return Response.redirect(BASE + "/moje-konto")
        if not self.onboarding_done() and not ONBOARDING_OPEN.fullmatch(route):
            return Response.redirect(BASE + "/start/witaj")
        match = re.fullmatch(r"/start/([a-z]+)", route)
        if match:
            return self.page_onboarding(req, session, match.group(1))
        match = re.fullmatch(r"/osoby/urzadzenia/([1-9][0-9]{0,9})/(odlacz|przypisz)", route)
        if match:
            return self.page_node_action(session, match.group(1), match.group(2))
        match = re.fullmatch(rf"/osoby/({LOGIN_PATH})(?:/([a-z0-9]+))?", route)
        if match and match.group(1) not in ("urzadzenia", "byle", "dodaj", "polacz"):
            return self.page_person(req, session, match.group(1), match.group(2))
        match = re.fullmatch(rf"/eksport/({ULID})", route)
        if match:
            return self.page_export_progress(session, match.group(1))
        match = re.fullmatch(rf"/eksport/({ULID})/plik", route)
        if match:
            return self.export_download(session, match.group(1))
        match = re.fullmatch(r"/dostep/okno/([A-Za-z0-9._-]{1,64})", route)
        if match:
            summary = data.breakglass_summary(match.group(1))
            if summary is None:
                return self.html(self.view(session).error("Nie znaleziono", "Nie ma takiego okna."), 404)
            return self.html(self.view(session).access_window(summary))
        handler = self.get_routes.get(route)
        if handler is None:
            return self.html(self.view(session).error("Nie znaleziono", "Nie ma takiej strony."), 404)
        return handler(req, session)

    def pre_cookie(self, req: Request) -> tuple[str, list]:
        pre = req.cookies.get(PRE_COOKIE)
        if pre and re.fullmatch(r"[A-Za-z0-9_-]{43}", pre):
            return pre, []
        pre = secrets.token_urlsafe(32)
        return pre, [("Set-Cookie", f"{PRE_COOKIE}={pre}; Path=/; Secure; HttpOnly; SameSite=Strict")]

    def page_login(self, req: Request, error: str | None = None, login_value: str = "",
                   status: int = 200) -> Response:
        if error is None and self.session(req) is not None:
            return Response.redirect(BASE + "/")
        pre, headers = self.pre_cookie(req)
        view = self.view()
        if error:
            view.flash.append(("error", error))
        elif req.query.get("powod") == "bezczynnosc":
            view.flash.append(("info", "Wylogowano automatycznie po 5 minutach bez aktywności."))
        setup_available = not store.regular_active_users(store.load_users())
        return self.html(view.login(pre, login_value, setup_available), status, headers)

    def page_setup(self, req: Request, error: str | None = None, status: int = 200) -> Response:
        if store.regular_active_users(store.load_users()):
            return Response.redirect(BASE + "/logowanie")
        pre, headers = self.pre_cookie(req)
        view = self.view()
        if error:
            view.flash.append(("error", error))
        return self.html(view.setup(pre), status, headers)

    def todo_items(self, snap: dict, doc: dict, now: float) -> list[dict]:
        """„Do zrobienia” on the dashboard in a fixed order of priority (see the 0.3.0 mockup)."""
        items: list[dict] = []
        lockdown = data.status("lockdown") or {}
        if lockdown.get("mode") == "lockdown":
            items.append({"level": "bad", "title": "Blokada tymczasowa jest włączona",
                          "text": "CRM jest zamknięty dla wszystkich. Zdejmij ją, gdy zagrożenie minie.",
                          "href": "bezpieczenstwo", "button": "Zarządzaj blokadą"})
        if self.recovery_state().get("state") != "confirmed":
            items.append({"level": "bad", "title": "Zapisz pakiet odzyskiwania",
                          "text": "Zajmie ok. 10 minut. Przygotuj kartkę i pendrive. Bez pakietu nie odzyskasz dostępu "
                                  "po awarii.", "href": "odzyskiwanie/pakiet", "button": "Zapisz pakiet"})
        contacts = data.contacts()
        if not (isinstance(contacts, dict) and isinstance(contacts.get("primary"), dict)):
            items.append({"level": "warn", "title": "Uzupełnij kontakty incydentów",
                          "text": "Kogo dostawca powiadamia o incydencie i kto zgłasza naruszenie do UODO.",
                          "href": "bezpieczenstwo#kontakty", "button": "Uzupełnij"})
        crm = data.crm(snap)
        built = people.build(doc, data.nodes(snap), crm.get("accounts") or [], store.load_users(), data.staff(snap), now)
        for row in built["rows"]:
            for waiting in row["person"].get("waiting") or []:
                kind = waiting.get("kind")
                items.append({"level": "warn", "title": f"Zatwierdź {'komputer' if kind == 'computer' else 'telefon'}: "
                                                        f"{row['person'].get('full_name')}",
                              "text": f"Urządzenie czeka od {validate.local_display(waiting.get('since'), self.config.tz)}. "
                                      "Zrób to, gdy ta osoba jest obok Ciebie.",
                              "href": f"osoby/{row['login']}/zatwierdz?urzadzenie={kind}", "button": "Zatwierdź"})
        for row in built["rows"]:
            account = row["account"]
            if row["person"].get("state") == "active" and account and account.get("is_active") is not False \
                    and not account.get("password_set"):
                expires = people.link_expires(row["person"])
                text = ("Link do CRM wygasł. " if expires is not None and expires < now else
                        f"Link do CRM ważny do {validate.local_display(validate.format_utc(expires), self.config.tz)}. "
                        if expires else "")
                items.append({"level": "", "title": f"{row['person'].get('full_name')}: jeszcze bez hasła do CRM",
                              "text": text + "Karta zginęła? Daj nowy link.", "href": f"osoby/{row['login']}/link",
                              "button": "Nowy link"})
        admins = store.regular_active_users(store.load_users())
        if len(admins) == 1:
            items.append({"level": "", "title": "Dodaj drugiego administratora",
                          "text": "Gdy jedyny administrator zgubi telefon, nikt nie przywróci mu dostępu do panelu.",
                          "href": "osoby/dodaj?rola=administrator", "button": "Dodaj"})
        if crm.get("ok") and crm.get("resend") is False:
            items.append({"level": "", "title": "Skonfiguruj wysyłkę e-maili (Resend)",
                          "text": "Bez niej CRM nie ma „Nie pamiętam hasła”, a linki do CRM przekazujesz tylko osobiście. "
                                  "Ustawisz ją w CRM: Integracje → Powiadomienia.",
                          "href": "osoby", "button": "Osoby"})
        update = data.status("update") or {}
        for pending in update.get("pending") or []:
            if isinstance(pending, dict) and pending.get("state") == "waiting-approval":
                items.append({"level": "", "title": "Nowa wersja systemu czeka na Twoją decyzję",
                              "text": f"Wersja {pending.get('version')}. Po zatwierdzeniu zainstaluje się w nocy.",
                              "href": "aktualizacje", "button": "Zobacz"})
                break
        breakglass = data.status("breakglass") or {}
        if breakglass.get("active"):
            items.append({"level": "", "title": "Dostęp serwisowy jest otwarty",
                          "text": "Dostawca może się zalogować do "
                                  f"{validate.local_display(breakglass.get('expires_at'), self.config.tz)}. Zamknij go, "
                                  "gdy praca jest skończona.", "href": "dostep", "button": "Zobacz"})
        return items

    def people_data(self, snap: dict | None = None) -> tuple[dict, dict, dict]:
        snap = data.snapshot() if snap is None else snap
        doc = data.people_doc()
        built = people.build(doc, data.nodes(snap), data.crm(snap).get("accounts") or [], store.load_users(),
                             data.staff(snap), self.clock())
        return snap, doc, built

    def page_dashboard(self, req: Request, session: Session) -> Response:
        snap, doc, built = self.people_data()
        return self.html(self.view(session).dashboard(data.all_status(), self.clock(),
                                                      self.todo_items(snap, doc, self.clock()), built["counts"]))

    def pending_items(self) -> tuple[dict | None, list[dict]]:
        update = data.status("update")
        items = []
        for entry in (update or {}).get("pending") or []:
            if isinstance(entry, dict):
                item = dict(entry)
                item["_detail"] = data.pending_release(entry.get("version")) or {}
                items.append(item)
        return update, items

    def page_releases(self, req: Request, session: Session) -> Response:
        update, items = self.pending_items()
        return self.html(self.view(session).releases(update, items, data.audit_tail(("update",), 40)))

    def page_access(self, req: Request, session: Session) -> Response:
        return self.html(self.view(session).access(data.status("breakglass"), data.breakglass_summaries(),
                                                   data.audit_tail(("breakglass",), 40)))

    def page_features(self, req: Request, session: Session) -> Response:
        _, items = self.pending_items()
        widening = [i for i in items if i.get("egress_widening") or (i["_detail"].get("egress") or {}).get("widening")]
        return self.html(self.view(session).features(data.features(), data.status("egress"), widening))

    def page_people(self, req: Request, session: Session) -> Response:
        return self.html(self.view(session).people_list(self.people_data()[2]))

    def page_people_devices(self, req: Request, session: Session) -> Response:
        snap, doc, built = self.people_data()
        section = snap.get("nodes") if isinstance(snap.get("nodes"), dict) else {}
        view = self.view(session)
        if section and not section.get("ok", True):
            view.flash.append(("error", "Nie udało się odświeżyć listy urządzeń; pokazuję ostatnią znaną."))
        return self.html(view.people_devices(built, data.nodes(snap), doc, section.get("ts")))

    def page_people_former(self, req: Request, session: Session) -> Response:
        return self.html(self.view(session).people_former(self.people_data()[2]))

    def page_person(self, req: Request, session: Session, login: str, action: str | None) -> Response:
        snap, doc, built = self.people_data()
        row = next((r for r in built["rows"] + built["former"] if r["login"] == login), None)
        if row is None:
            return self.html(self.view(session).error("Nie znaleziono", "Nie ma takiej osoby na liście."), 404)
        resend = data.crm(snap).get("resend") is True
        removed = row["person"].get("state") == "removed"
        if action is None:
            history = [e for e in data.audit_tail(("console", "device"), 400)
                       if isinstance(e.get("params"), dict) and (e["params"].get("login") == login
                                                                 or e["params"].get("owner") == login)
                       and e.get("event") != "console.request"]
            return self.html(self.view(session).person_details(row, history, resend))
        if action == "odbierz":
            others = [u for u in store.regular_active_users(store.load_users()) if u != login]
            return self.html(self.view(session).revoke_page(row, req.query.get("tryb", ""), not others))
        if removed:
            return Response.redirect(f"{BASE}/osoby/{login}")
        if action in PERSON_ACTIONS:
            if (action in ("haslo", "kod") and (login == session.login or row["user"] is None)) \
                    or (action == "rola" and (login == session.login or row["person"].get("role") == "posel")) \
                    or (action in ("link", "2fa") and not row["person"].get("crm_id")) \
                    or (action == "crm" and row["person"].get("crm_id")):
                return Response.redirect(f"{BASE}/osoby/{login}")
            return self.html(self.view(session).person_action(row, action, resend))
        if action == "urzadzenie":
            return self.html(self.view(session).device_add(row))
        if action == "zatwierdz":
            device = req.query.get("urzadzenie")
            device = device if device in contract.DEVICE_KINDS else "iphone"
            vpn = store.office_env().get("LEGATTO_HOST_VPN", "")
            return self.html(self.view(session).approve_page(row, device, f"https://{vpn}" if vpn else ""))
        return self.html(self.view(session).error("Nie znaleziono", "Nie ma takiej strony."), 404)

    def page_node_action(self, session: Session, node_id: str, action: str) -> Response:
        snap, doc, built = self.people_data()
        node = next((n for n in data.nodes(snap) if str(n.get("id")) == node_id), None)
        if node is None or people.is_server(node) or people.is_vendor(node):
            return self.html(self.view(session).error("Nie znaleziono", "Nie ma takiego urządzenia."), 404)
        owner = people.owner_of(node, doc)
        if action == "przypisz":
            if owner is not None:
                return Response.redirect(f"{BASE}/osoby/{owner}")
            return self.html(self.view(session).assign_page(node, built["rows"]))
        return self.html(self.view(session).detach_page(node, (doc["people"].get(owner or "") or None)))

    def page_wizard(self, req: Request, session: Session) -> Response:
        query = req.query
        if "krok" not in query:  # a new wizard: presets from the link (first-run guide, „Dodaj ponownie”)
            back = self.back_param(query.get("back"))
            session.wizard = {"back": back}
            role = query.get("rola")
            if role == "posel":
                session.wizard.update({"role": "posel", "panel": False})
            elif role == "administrator":
                session.wizard["role"] = "administrator"
            again = data.people_doc()["people"].get(query.get("ponownie", ""))
            if isinstance(again, dict) and again.get("state") == "removed":
                session.wizard.update({k: again.get(k) for k in ("full_name", "email", "login")})
                if again.get("role") in ("administrator", "pracownik", "asystent"):
                    session.wizard["role"] = again["role"]
        try:
            step = min(max(int(query.get("krok", "1")), 1), 4)
        except ValueError:
            step = 1
        w = session.wizard
        needed = {2: ("full_name", "email", "login"), 3: ("role",), 4: ("device",)}
        for earlier in range(2, step + 1):
            if any(not w.get(key) for key in needed[earlier]):
                return Response.redirect(f"{BASE}/osoby/dodaj?krok={earlier - 1}")
        if w.get("role") == "posel" and self.onboarding_done():
            session.wizard = {}
            session.flash.append(("error", "Konto Posła zakłada się tylko w pierwszej konfiguracji."))
            return Response.redirect(f"{BASE}/osoby")
        admins = len(store.regular_active_users(store.load_users()))
        info = {"admins": admins, "resend": data.crm().get("resend") is True}
        return self.html(self.view(session).wizard(step, w, info))

    def wizard_step(self, req: Request, session: Session, form: dict) -> Response:
        """POST /osoby/dodaj: one answer of the wizard, kept in the session (no request, no TOTP)."""
        w = session.wizard
        try:
            step = int(form.get("krok", ""))
        except ValueError:
            step = 0
        try:
            if step == 1:
                full_name = validate.plain_text(self._text(form.get("full_name", "")), "full_name", 2,
                                                validate.CRM_NAME_MAX)
                email = validate.crm_email(form.get("email", "").strip().lower())
                login = form.get("login", "").strip().lower() or self.free_login(full_name)
                if not login:
                    raise Invalid("bad_login", "Nie udało się utworzyć loginu z imienia i nazwiska. Wpisz go w "
                                               "„Szczegóły: login”.")
                validate.person_login(login)
                self.check_free_login(login)
                w.update({"full_name": full_name, "email": email, "login": login})
            elif step == 2:
                if w.get("role") == "posel":
                    w["panel"] = form.get("panel") == "1"
                else:
                    role = form.get("role", "")
                    if role not in ("pracownik", "administrator"):
                        raise Invalid("bad_params", "Wybierz rolę.")
                    w["role"] = "asystent" if role == "pracownik" and form.get("scope") == "view" else role
            elif step == 3:
                device = form.get("device", "")
                if device not in contract.DEVICE_KINDS + ("none",):
                    raise Invalid("bad_params", "Wybierz urządzenie.")
                ttl = form.get("key_ttl", contract.PREAUTH_TTL)
                w.update({"device": device, "device_label": validate.plain_text(
                    self._text(form.get("device_label", "")), "device_label", 0, validate.DEVICE_LABEL_MAX),
                          "key_ttl": ttl if ttl in (contract.PREAUTH_TTL, contract.PREAUTH_TTL_CARD)
                          else contract.PREAUTH_TTL})
            else:
                raise Invalid("bad_params", "Nieznany krok kreatora.")
        except Invalid as exc:
            session.flash.append(("error", str(exc)))
            return Response.redirect(f"{BASE}/osoby/dodaj?krok={max(step, 1)}")
        return Response.redirect(f"{BASE}/osoby/dodaj?krok={step + 1}")

    @staticmethod
    def taken_logins() -> set[str]:
        doc = data.people_doc()
        return (set(people.active(doc)) | set(store.load_users()) | set(data.staff())
                | {contract.EMERGENCY_LOGIN})

    def free_login(self, full_name: str) -> str:
        base = validate.login_from_name(full_name)
        if not base:
            return ""
        taken = self.taken_logins()
        for suffix in [""] + [f"-{n}" for n in range(2, 50)]:
            candidate = base[:41 - len(suffix)] + suffix
            if candidate not in taken and validate.LOGIN_RE.fullmatch(candidate):
                return candidate
        return ""

    def check_free_login(self, login: str) -> None:
        if login in self.taken_logins():
            raise Invalid("exists", f"Login {login} jest już zajęty. Wpisz inny w „Szczegóły: login”.")

    def page_import(self, req: Request, session: Session) -> Response:
        snap, doc, built = self.people_data()
        login, crm_id = req.query.get("login", ""), req.query.get("crm", "")
        entry = next((e for e in built["legacy"] if (login and e["login"] == login)
                      or (crm_id and (e.get("crm") or {}).get("id") == crm_id)), None)
        if entry is None:
            return Response.redirect(f"{BASE}/osoby")
        linked = {p.get("crm_id") for p in people.active(doc).values()}
        accounts = [a for a in data.crm(snap).get("accounts") or [] if a.get("id") not in linked]
        suggestion = self.free_login(entry.get("full_name") or "") if not entry.get("login") else entry["login"]
        return self.html(self.view(session).import_page(entry, accounts, suggestion))

    def page_backup(self, req: Request, session: Session) -> Response:
        admin_url = f"https://{self.config.host}/admin/eksport-danych"
        return self.html(self.view(session).backup_overview(data.all_status(), self.recovery_state(),
                                                            data.status("export"), admin_url))

    def page_recovery(self, req: Request, session: Session) -> Response:
        back = self.back_param(req.query.get("back"))
        return self.html(self.view(session).recovery(self.recovery_state(), back, onboarding=back is not None))

    def page_recovery_code(self, req: Request, session: Session) -> Response:
        back = self.back_param(req.query.get("back"))
        if self.recovery_state().get("state") == "confirmed" or req.query.get("rozumiem") != "1":
            return Response.redirect(f"{BASE}/odzyskiwanie/pakiet" + (f"?back={back}" if back else ""))
        return self.html(self.view(session).recovery_code(back, onboarding=back is not None))

    def page_my_account(self, req: Request, session: Session) -> Response:
        return self.html(self.view(session).my_account(session.must_change))

    def page_security(self, req: Request, session: Session) -> Response:
        return self.html(self.view(session).security(data.status("lockdown"), data.contacts(),
                                                     data.audit_tail(("console", "device", "lockdown"), 40)))

    def page_blackbox_confirm(self, req: Request, session: Session) -> Response:
        return self.html(self.view(session).blackbox_confirm(data.status("lockdown"), self.config.slug))

    def page_export_progress(self, session: Session, eid: str) -> Response:
        if eid not in session.requests:
            return self.html(self.view(session).expired_result(eid), 404)
        return self.html(self.view(session).export_progress(eid, data.export_result(eid)))

    def page_onboarding_start(self, req: Request, session: Session) -> Response:
        return Response.redirect(BASE + "/start/witaj")

    def page_onboarding(self, req: Request, session: Session, step: str) -> Response:
        if step not in [key for key, _ in pages.ONBOARDING_STEPS]:
            return self.html(self.view(session).error("Nie znaleziono", "Nie ma takiego kroku."), 404)
        return self.html(self.view(session).onboarding(
            step, contacts=data.contacts(), features=data.features(), update=data.status("update"),
            users=store.load_users(), crm=data.crm(), registry=data.people_doc(), recovery=self.recovery_state()))

    def page_result(self, session: Session, rid: str) -> Response:
        owned = session.requests.get(rid)
        if owned is None:
            return self.html(self.view(session).expired_result(rid), 404)
        rtype, submitted, back = owned
        result = data.result(rid)
        if result is None:
            if self.clock() - submitted < OWNED_REQUEST_TTL:
                return self.html(self.view(session).pending_result(rid, rtype))
            return self.html(self.view(session).expired_result(rid), 404)
        self.apply_result(session, result)
        ok = result.get("status") == "ok"
        if ok and rtype == "recovery.generate" and isinstance(result.get("data"), dict):
            return self.html(self.view(session).recovery_package(rid, result["data"], back,
                                                                 onboarding=bool(back and back.startswith("start/"))))
        if ok and rtype == "export.start":
            return Response.redirect(f"{BASE}/eksport/{rid}")
        if ok and rtype in REDIRECT_ON_OK:
            session.flash.append(("ok", str(result.get("message") or "Wykonano.")))
            target = back if rtype == "recovery.confirm" and back else REDIRECT_ON_OK[rtype]
            return Response.redirect(f"{BASE}/{target}")
        data_ = result.get("data") if isinstance(result.get("data"), dict) else {}
        login = (data_.get("person") or {}).get("login") if isinstance(data_.get("person"), dict) else None
        if ok and rtype == "person.add":
            done = session.wizard.get("back") or (f"osoby/{login}" if login else "osoby")
            session.wizard = {}
            return self.html(self.view(session).person_card(data_, done))
        if ok and rtype == "person.device.approve":
            row = next((r for r in self.people_data()[2]["rows"] if r["login"] == login), None)
            return self.html(self.view(session).approve_done(result, row))
        if ok and rtype in REDIRECT_BACK_ON_OK:
            session.flash.append(("ok", str(result.get("message") or "Wykonano.")))
            if rtype == "person.import":
                target = f"osoby/{self.result_login(result, session, rid)}"
            elif rtype == "device.revoke":
                target = "osoby/urzadzenia"
            else:
                target = back or self.back_for(rtype)
            return Response.redirect(f"{BASE}/{target}")
        if ok and back and back.startswith("start/") and not rtype.startswith(("person.", "console.user.")):
            session.flash.append(("ok", str(result.get("message") or "Wykonano.")))
            return Response.redirect(f"{BASE}/{back}")
        extra = session.secrets.get(rid) if ok else None
        if rtype.startswith("person.") and rtype != "person.add" and (login or data_.get("login")):
            target = f"osoby/{login or data_.get('login')}"
        else:
            target = back or self.back_for(rtype)
        if session.must_change:
            target = "moje-konto"
        if rtype == "person.add":
            target = "osoby/dodaj?krok=4"
        return self.html(self.view(session).result(result, extra, target))

    @staticmethod
    def result_login(result: dict, session: Session, rid: str) -> str:
        login = (session.secrets.get(rid) or {}).get("login")
        return login if isinstance(login, str) and validate.LOGIN_RE.fullmatch(login) else ""

    @staticmethod
    def back_for(rtype: str) -> str:
        return {"breakglass": "dostep", "update": "aktualizacje", "device": "osoby/urzadzenia", "person": "osoby",
                "features": "funkcje", "recovery": "odzyskiwanie", "contacts": "bezpieczenstwo",
                "console": "moje-konto", "lockdown": "bezpieczenstwo", "export": "odzyskiwanie"}.get(
                    rtype.split(".")[0], "")

    def apply_result(self, session: Session, result: dict) -> None:
        """Session side effects of finished requests (password change clears the must-change flag)."""
        rid = result.get("id")
        if result.get("type") == "console.user.password" and result.get("status") == "ok" \
                and isinstance(rid, str) and session.secrets.get(rid, {}).get("_self"):
            session.must_change = False

    @staticmethod
    def open_regular(location: str, limit: int | None = None) -> tuple[BinaryIO, int] | None:
        try:
            fd = os.open(location, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            return None
        handle = os.fdopen(fd, "rb")
        size = os.fstat(handle.fileno()).st_size
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode) or (limit is not None and size > limit):
            handle.close()
            return None
        return handle, size

    def download(self, session: Session, rid: str, which: str) -> Response:
        result = data.result(rid)
        if rid not in session.requests or result is None or result.get("type") != "recovery.generate" \
                or result.get("status") != "ok" or not isinstance(result.get("data"), dict):
            return self.html(self.view(session).expired_result(rid), 404)
        names = {}
        for key in ("file", "card"):
            name = result["data"].get(key)
            if isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name):
                names[key] = name
        if which != "zip":
            if which not in names:
                return self.html(self.view(session).expired_result(rid), 404)
            opened = self.open_regular(os.path.join(contract.path(contract.RECOVERY_DIR), names[which]),
                                       256 * 1024 * 1024)
            if opened is None:
                return self.html(self.view(session).expired_result(rid), 404)
            handle, size = opened
            return Response(200, b"", "application/octet-stream",
                            [("Content-Disposition", f'attachment; filename="{names[which]}"')], file=handle, length=size)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for key in ("file", "card"):
                if key not in names:
                    continue
                opened = self.open_regular(os.path.join(contract.path(contract.RECOVERY_DIR), names[key]),
                                           64 * 1024 * 1024)
                if opened is None:
                    return self.html(self.view(session).expired_result(rid), 404)
                with opened[0] as handle:
                    archive.writestr(names[key], handle.read())
            archive.writestr("CZYTAJ-MNIE.txt", self.recovery_readme(result["data"]))
        stamp = dt.datetime.fromtimestamp(self.clock(), dt.timezone.utc).strftime("%Y-%m-%d")
        filename = f"legatto-pakiet-odzyskiwania-{self.config.slug or 'biuro'}-{stamp}.zip"
        return Response(200, buffer.getvalue(), "application/zip",
                        [("Content-Disposition", f'attachment; filename="{filename}"')])

    def recovery_readme(self, d: dict) -> str:
        return (f"Pakiet odzyskiwania biura: {self.config.title}\n\n"
                f"  {d.get('file')}  - zaszyfrowany pakiet (age, hasło z 10 słów)\n"
                f"                     SHA-256 {d.get('sha256')}\n"
                + (f"  {d.get('card')}  - karta do wydruku: szyfrogram jako kody QR i linie tekstu\n" if d.get("card") else "")
                + "\nHASŁA NIE MA W TYM ARCHIWUM. Przechowuj je osobno, na papierze, u innej zaufanej osoby.\n"
                  "Archiwum zapisz na dwóch nośnikach offline. Wyciek pakietu razem z hasłem to bezpośrednie zagrożenie\n"
                  "dla danych osobowych. Utratę lub podejrzenie wycieku zgłoś dostawcy oprogramowania natychmiast.\n"
                  "Pakietu używa się tylko z dostawcą albo według instrukcji z karty do wydruku.\n")

    def export_download(self, session: Session, eid: str) -> Response:
        result = data.export_result(eid)
        if eid not in session.requests or not isinstance(result, dict) or result.get("state") != "ready":
            return self.html(self.view(session).expired_result(eid), 404)
        name = result.get("file")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", name):
            return self.html(self.view(session).expired_result(eid), 404)
        opened = self.open_regular(os.path.join(contract.path(contract.EXPORT_DIR), eid, name))
        if opened is None:
            return self.html(self.view(session).expired_result(eid), 404)
        handle, size = opened
        return Response(200, b"", "application/octet-stream",
                        [("Content-Disposition", f'attachment; filename="{name}"')], file=handle, length=size)

    # --- POST ------------------------------------------------------------------------------------------------
    def same_origin(self, req: Request) -> bool:
        origin = req.headers.get("origin")
        if origin is not None and origin != f"https://{self.config.host}":
            return False
        fetch_site = req.headers.get("sec-fetch-site")
        return fetch_site in (None, "same-origin")

    def post(self, req: Request, route: str) -> Response:
        if not self.same_origin(req):
            return self.html(self.view().error("Odmowa", "Żądanie spoza panelu (Origin)."), 403)
        try:
            form = req.form()
        except Invalid as exc:
            return self.html(self.view().error("Odmowa", str(exc)), 400)
        if route == "/logowanie":
            return self.login(req, form)
        if route == "/konfiguracja":
            return self.setup(req, form)
        session = self.session(req)
        if session is None:
            return Response.redirect(BASE + "/logowanie")
        if not hmac.compare_digest(form.get("csrf", "").encode(), session.csrf.encode()):
            return self.html(self.view(session).error("Odmowa", "Nieprawidłowy token formularza (CSRF). Odśwież "
                                                                "stronę i spróbuj ponownie."), 403)
        if route == "/wyloguj":
            self.sessions.destroy(req.cookies.get(SESSION_COOKIE))
            idle = form.get("powod") == "bezczynnosc"
            return Response(303, b"", "text/plain; charset=utf-8",
                            [("Location", BASE + "/logowanie" + ("?powod=bezczynnosc" if idle else "")),
                             ("Set-Cookie", f"{SESSION_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")])
        if session.must_change and route != "/moje-konto/haslo":
            return Response.redirect(BASE + "/moje-konto")
        if route == "/osoby/dodaj":
            return self.wizard_step(req, session, form)
        action = self.actions.get(route)
        if action is None:
            return self.html(self.view(session).error("Nie znaleziono", "Nie ma takiej operacji."), 404)
        builder, back = action
        requested_back = self.back_param(form.get("back"))
        error_back = requested_back or back
        try:
            totp = form.get("totp", "").strip()
            if not validate.TOTP_RE.fullmatch(totp):
                raise Invalid("bad_totp", "Podaj 6-cyfrowy kod TOTP.")
            rtype, params, extra = builder(form, session)
            params = validate.params_for(rtype, params)
            rid = self.submit(rtype, params, session.login, req.ip, {"method": "local-totp", "totp": totp})
        except Invalid as exc:
            session.flash.append(("error", str(exc)))
            if route == "/odzyskiwanie":  # back to the TOTP step, not to the start of the guide
                query = "rozumiem=1" + (f"&back={requested_back}" if requested_back else "")
                return Response.redirect(f"{BASE}/odzyskiwanie/kod?{query}")
            pack = form.get("rid", "")
            if route == "/odzyskiwanie/potwierdz" and re.fullmatch(ULID, pack) and pack in session.requests:
                return Response.redirect(f"{BASE}/zadania/{pack}")  # stay on the page with the passphrase
            if route == "/osoby/dodaj/utworz":
                return Response.redirect(f"{BASE}/osoby/dodaj?krok=4")
            return Response.redirect(f"{BASE}/{error_back}")
        session.requests[rid] = (rtype, self.clock(), requested_back)
        if extra:
            session.secrets[rid] = extra
        self.prune_session(session)
        result = self.wait_result(rid, self.config.submit_wait)
        if result is not None:
            self.apply_result(session, result)
        return Response.redirect(f"{BASE}/zadania/{rid}")

    @staticmethod
    def prune_session(session: Session) -> None:
        now = time.time()
        for rid in [r for r, owned in session.requests.items() if now - owned[1] > OWNED_REQUEST_TTL]:
            session.requests.pop(rid, None)
            session.secrets.pop(rid, None)

    # --- spool ------------------------------------------------------------------------------------------------
    def submit(self, rtype: str, params: dict, user: str, ip: str, auth: dict) -> str:
        rid = crypto.new_ulid(self.clock())
        request = {"v": contract.REQUEST_VERSION, "id": rid, "type": rtype, "ts": validate.format_utc(self.clock()),
                   "actor": {"user": user, "ip": ip}, "auth": auth, "params": params}
        raw = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(raw) > contract.REQUEST_MAX_BYTES:
            raise Invalid("too_large", "Dane formularza są zbyt duże.")
        incoming = contract.path(contract.REQUESTS_INCOMING)
        tmp = os.path.join(incoming, rid + ".json.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o640)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(tmp, os.path.join(incoming, rid + ".json"))
        return rid

    def wait_result(self, rid: str, timeout: float) -> dict | None:
        deadline = time.monotonic() + timeout
        while True:
            result = data.result(rid)
            if result is not None or time.monotonic() >= deadline:
                return result
            time.sleep(0.15)

    # --- login, setup, logout ----------------------------------------------------------------------------------
    def login(self, req: Request, form: dict) -> Response:
        pre = req.cookies.get(PRE_COOKIE, "")
        if not pre or not hmac.compare_digest(form.get("csrf", "").encode(), pre.encode()):
            return self.page_login(req, "Sesja formularza wygasła. Spróbuj ponownie.", status=403)
        login = form.get("login", "").strip().lower()
        password = form.get("password", "")
        totp = form.get("totp", "").strip()
        generic = "Nieprawidłowy login, hasło lub kod TOTP."
        # Keyed by client address only: a per-login key let any tailnet client lock an account
        # (the emergency login name is fixed) for every device. Guessing from many devices is
        # still bounded by the second factor and the executor's TOTP lockout.
        if self.throttle.blocked("ip:" + req.ip):
            return self.page_login(req, "Zbyt wiele nieudanych prób. Odczekaj 15 minut.", login, 429)
        user = store.load_users().get(login) if validate.LOGIN_RE.fullmatch(login) else None
        stored = user.get("password") if isinstance(user, dict) and user.get("enabled") else None
        password_ok = crypto.scrypt_verify(password[:PASSWORD_MAX], stored if isinstance(stored, str)
                                           else crypto.dummy_hash())
        if not (password_ok and isinstance(stored, str)) or not validate.TOTP_RE.fullmatch(totp):
            self.throttle.fail("ip:" + req.ip)
            log(f"login failed (password) from {req.ip}")
            return self.page_login(req, generic, login, 401)
        rid = self.submit("console.login", {}, login, req.ip, {"method": "local-totp", "totp": totp})
        result = self.wait_result(rid, self.config.submit_wait)
        if result is None:
            return self.page_login(req, "Serwer nie potwierdził kodu TOTP w czasie. Spróbuj ponownie za chwilę.",
                                   login, 503)
        if result.get("status") != "ok":
            self.throttle.fail("ip:" + req.ip)
            message = result.get("message") if result.get("code") in ("totp_replay", "totp_locked") else generic
            return self.page_login(req, str(message), login, 401)
        result_data = result.get("data") if isinstance(result.get("data"), dict) else {}
        must_change = bool(result_data.get("must_change", user.get("must_change")))
        token, _ = self.sessions.create(login, str(result_data.get("display_name") or user.get("display_name") or login),
                                        req.ip, must_change)
        log(f"login {login} from {req.ip}")
        return Response(303, b"", "text/plain; charset=utf-8",
                        [("Location", BASE + ("/moje-konto" if must_change else "/")),
                         ("Set-Cookie", f"{SESSION_COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict"),
                         ("Set-Cookie", f"{PRE_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")])

    def setup(self, req: Request, form: dict) -> Response:
        pre = req.cookies.get(PRE_COOKIE, "")
        if not pre or not hmac.compare_digest(form.get("csrf", "").encode(), pre.encode()):
            return self.page_setup(req, "Sesja formularza wygasła. Spróbuj ponownie.", 403)
        if self.throttle.blocked("setup:" + req.ip):
            return self.page_setup(req, "Zbyt wiele nieudanych prób. Odczekaj 15 minut.", 429)
        try:
            login = validate.console_login(form.get("login", "").strip().lower())
            display_name = validate.plain_text(" ".join(form.get("display_name", "").split()), "display_name", 2,
                                               validate.DISPLAY_NAME_MAX)
            code = crypto.normalize_setup_code(form.get("code", ""))
            if not validate.SETUP_CODE_RE.fullmatch(code):
                raise Invalid("bad_setup_code", "Kod konfiguracji ma postać XXXX-XXXX-XXXX-XXXX.")
            self.check_new_password(form.get("password", ""), form.get("password2", ""), login)
            params = validate.params_for("console.setup", {"login": login, "display_name": display_name,
                                                           "scrypt": crypto.scrypt_hash(form["password"])})
        except Invalid as exc:
            return self.page_setup(req, str(exc), 400)
        rid = self.submit("console.setup", params, login, req.ip, {"method": "setup-code", "code": code})
        result = self.wait_result(rid, self.config.setup_wait)
        if result is None:
            return self.page_setup(req, "Serwer nie odpowiedział. Jeśli konto powstało, poproś dostawcę o reset "
                                        "TOTP; w przeciwnym razie spróbuj ponownie.", 503)
        if result.get("status") != "ok":
            self.throttle.fail("setup:" + req.ip)
        return self.html(self.view().result(result, None, "logowanie"), 200 if result.get("status") == "ok" else 400)

    def check_new_password(self, new: str, repeat: str, login: str) -> None:
        if new != repeat:
            raise Invalid("password_mismatch", "Hasła nie są takie same.")
        if not PASSWORD_MIN <= len(new) <= PASSWORD_MAX:
            raise Invalid("weak_password", f"Hasło musi mieć od {PASSWORD_MIN} do {PASSWORD_MAX} znaków.")
        if new.strip().lower() == login or len(set(new)) < 5:
            raise Invalid("weak_password", "Hasło jest zbyt proste.")

    # --- action builders: (form, session) -> (type, params, extra shown once) -------------------------------------
    @staticmethod
    def _int(value: str, field_name: str) -> int:
        if not re.fullmatch(r"[0-9]{1,3}", value or ""):
            raise Invalid("bad_params", f"Pole {field_name} musi być liczbą.")
        return int(value)

    @staticmethod
    def _text(value: str) -> str:
        return " ".join((value or "").split())

    @staticmethod
    def _lines(value: str) -> list[str]:
        return [line.strip().lower() for line in (value or "").splitlines() if line.strip()]

    @staticmethod
    def _bool(value: str) -> bool:
        if value not in ("true", "false"):
            raise Invalid("bad_params", "Niepoprawna wartość przełącznika.")
        return value == "true"

    def act_autosecurity(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "update.autosecurity", {"enabled": self._bool(form.get("enabled", ""))}, {}

    def act_approve(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        params: dict[str, Any] = {"release": form.get("release", ""), "manifest_sha256": form.get("manifest_sha256", "")}
        not_before = form.get("not_before", "").strip()
        if not_before:
            params["not_before"] = self.local_to_utc(not_before)
        if "install_now" in form:
            params["install_now"] = self._bool(form["install_now"])
        return "update.approve", params, {}

    def local_to_utc(self, value: str) -> str:
        try:
            moment = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M")
            from zoneinfo import ZoneInfo

            local = moment.replace(tzinfo=ZoneInfo(self.config.tz))
        except Exception as exc:  # noqa: BLE001
            raise Invalid("bad_params", "Niepoprawna data „nie wcześniej niż”.") from exc
        return local.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def act_reject(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "update.reject", {"release": form.get("release", ""), "manifest_sha256": form.get("manifest_sha256", ""),
                                 "reason": self._text(form.get("reason", ""))}, {}

    def act_rollback(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        target = form.get("to", "").strip()
        return "update.rollback", ({"to": target} if target else {}), {}

    def act_bg_enable(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "breakglass.enable", {"hours": self._int(form.get("hours", ""), "hours"),
                                     "reason": self._text(form.get("reason", ""))}, {}

    def act_bg_disable(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "breakglass.disable", {"reason": self._text(form.get("reason", ""))}, {}

    def act_feature(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        feature = form.get("feature", "")
        params: dict[str, Any] = {"feature": feature, "enabled": self._bool(form.get("enabled", ""))}
        if feature == "ics" and "ics_hosts" in form:
            params["ics_hosts"] = self._lines(form["ics_hosts"])
        # Provider checkboxes: the hidden <feature>_providers field marks that the list was sent
        # (no box ticked = empty list), each ticked box is <feature>_provider_<name>=1.
        list_key = f"{feature}_providers"
        if feature in contract.FEATURE_PROVIDERS and list_key in form:
            params[list_key] = [name for name in contract.FEATURE_PROVIDERS[feature]
                                if form.get(f"{feature}_provider_{name}") == "1"]
        return "features.set", params, {}

    def act_revoke(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "device.revoke", {"node_id": form.get("node_id", "")}, {}

    def act_recovery(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        if form.get("rozumiem") != "1":
            raise Invalid("not_acknowledged", "Najpierw potwierdź, że rozumiesz zasady przechowywania pakietu.")
        return "recovery.generate", {}, {}

    def act_recovery_confirm(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        if form.get("zapisane") != "1":
            raise Invalid("not_acknowledged", "Zaznacz, że hasło i pliki są bezpiecznie zapisane.")
        return "recovery.confirm", {"sha256": form.get("sha256", "")}, {}

    def act_contacts(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        params: dict[str, Any] = {"notes": self._text(form.get("notes", ""))}
        for key in ("primary", "secondary", "iod"):
            person = {f: self._text(form.get(f"{key}_{f}", "")) for f in ("name", "email", "phone")}
            if key == "primary" or any(person.values()):
                params[key] = person
        return "contacts.set", params, {}

    def act_user_reset_totp(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        login = validate.console_login(form.get("login", ""))
        if login == session.login:
            raise Invalid("bad_params", "Własny kod zmieniasz w „Moje konto”.")
        return "console.user.reset_totp", {"login": login}, {}

    def act_own_totp(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "console.user.reset_totp", {"login": session.login}, {}

    def act_user_temp_password(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        login = validate.console_login(form.get("login", ""))
        if login == session.login:
            raise Invalid("bad_params", "Własne hasło zmieniasz w „Moje konto”.")
        temporary = crypto.new_password()
        return "console.user.password", {"login": login, "scrypt": crypto.scrypt_hash(temporary)}, \
            {"temporary_password": temporary}

    def act_password(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        user = store.load_users().get(session.login) or {}
        stored = user.get("password") if isinstance(user.get("password"), str) else crypto.dummy_hash()
        if not crypto.scrypt_verify(form.get("current", "")[:PASSWORD_MAX], stored):
            raise Invalid("bad_password", "Obecne hasło jest nieprawidłowe.")
        new = form.get("new", "")
        self.check_new_password(new, form.get("new2", ""), session.login)
        if new == form.get("current", ""):
            raise Invalid("weak_password", "Nowe hasło musi różnić się od obecnego.")
        return "console.user.password", {"login": session.login, "scrypt": crypto.scrypt_hash(new)}, {"_self": True}

    def act_lockdown_enable(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "lockdown.enable", {"reason": self._text(form.get("reason", ""))}, {}

    def act_lockdown_disable(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "lockdown.disable", {"reason": self._text(form.get("reason", ""))}, {}

    def act_blackbox(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        office = form.get("office", "").strip().lower()
        if office != self.config.slug:
            raise Invalid("bad_confirmation", "Wpisany identyfikator biura się nie zgadza. Czarna skrzynka nie została "
                                              "włączona.")
        return "lockdown.blackbox", {"office": office, "reason": self._text(form.get("reason", ""))}, {}

    def act_export(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "export.start", {}, {}

    def act_onboarding(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        contacts = data.contacts()
        if not (isinstance(contacts, dict) and isinstance(contacts.get("primary"), dict)):
            raise Invalid("onboarding_incomplete", "Najpierw zapisz kontakty incydentów.")
        if self.recovery_state().get("state") != "confirmed":
            raise Invalid("onboarding_incomplete", "Najpierw zapisz i potwierdź pakiet odzyskiwania.")
        return "console.onboarding", {}, {}

    # --- people ---------------------------------------------------------------------------------------------
    def act_person_add(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        w = session.wizard
        if not all(w.get(k) for k in ("full_name", "email", "login", "role", "device")):
            raise Invalid("wizard_incomplete", "Kreator nie jest kompletny. Zacznij od pierwszego kroku.")
        role = w["role"]
        panel = bool(w.get("panel")) if role == "posel" else role == "administrator"
        send = form.get("send_email") == "1"
        if send and data.crm().get("resend") is not True:
            raise Invalid("resend_missing", "Wysyłka e-maili nie jest skonfigurowana. Przekaż link osobiście.")
        return "person.add", {"login": w["login"], "full_name": w["full_name"], "email": w["email"], "role": role,
                              "panel": panel, "device": w["device"], "device_label": w.get("device_label") or "",
                              "key_ttl": w.get("key_ttl") or contract.PREAUTH_TTL, "send_email": send}, {}

    def act_person_import(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        login = form.get("login", "").strip().lower()
        return "person.import", {"login": login, "full_name": self._text(form.get("full_name", "")),
                                 "crm_id": form.get("crm_id", "")}, {"login": login}

    def act_person_crm_create(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "person.crm_create", {"login": form.get("login", ""), "email": form.get("email", "").strip().lower(),
                                     "send_email": form.get("send_email") == "1"}, {}

    def act_person_crm_link(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "person.crm_link", {"login": form.get("login", ""), "send_email": form.get("send_email") == "1"}, {}

    def act_person_reset_mfa(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "person.crm_reset_mfa", {"login": form.get("login", ""),
                                        "send_email": form.get("send_email") == "1"}, {}

    def act_person_role(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "person.role.set", {"login": form.get("login", ""), "role": form.get("role", "")}, {}

    def act_person_key(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "person.device.key", {"login": form.get("login", ""), "device": form.get("device", ""),
                                     "device_label": self._text(form.get("device_label", "")),
                                     "key_ttl": form.get("key_ttl", contract.PREAUTH_TTL)}, {}

    def act_person_approve(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "person.device.approve", {"login": form.get("login", ""),
                                         "auth_id": validate.auth_id_from_text(form.get("auth_code", "")),
                                         "device": form.get("device", ""),
                                         "device_label": self._text(form.get("device_label", ""))}, {}

    def act_person_assign(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "person.device.assign", {"login": form.get("login", ""), "node_id": form.get("node_id", "")}, {}

    def act_person_revoke(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        mode = form.get("mode", "")
        params: dict[str, Any] = {"login": form.get("login", ""), "mode": mode}
        if mode == "devices":
            params["node_ids"] = [key[5:] for key, value in form.items()
                                  if key.startswith("node_") and value == "1" and validate.NODE_ID_RE.fullmatch(key[5:])]
            if not params["node_ids"]:
                raise Invalid("bad_params", "Zaznacz urządzenie do odłączenia.")
        return "person.revoke", params, {}

    def act_person_resume(self, form: dict, session: Session) -> tuple[str, dict, dict]:
        return "person.resume", {"login": form.get("login", "")}, {}


# --- server -------------------------------------------------------------------------------------------------
class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "legatto-console"
    sys_version = ""
    timeout = 30
    app: App

    def address_string(self) -> str:
        return "caddy"

    def log_message(self, fmt: str, *args: Any) -> None:  # requests are logged in _serve without query strings
        pass

    def _serve(self) -> None:
        slots: threading.BoundedSemaphore = self.server.slots  # type: ignore[attr-defined]
        if not slots.acquire(blocking=False):
            self.send_error(503)
            return
        response: Response | None = None
        try:
            length = self.headers.get("Content-Length")
            body = b""
            if length:
                if not re.fullmatch(r"[0-9]{1,7}", length) or int(length) > MAX_BODY:
                    self.send_error(413)
                    return
                body = self.rfile.read(int(length))
            headers = {k.lower(): v for k, v in self.headers.items()}
            response = self.app.handle(Request(self.command, self.path, headers, body))
            self.send_response(response.status)
            self.send_header("Content-Type", response.content_type)
            self.send_header("Content-Length", str(response.length if response.file else len(response.body)))
            for key, value in response.headers:
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                if response.file is not None:
                    shutil.copyfileobj(response.file, self.wfile, 1024 * 1024)
                else:
                    self.wfile.write(response.body)
            if response.status >= 400:
                log(f"{self.command} {self.path.split('?')[0][:80]} -> {response.status}")
        finally:
            if response is not None and response.file is not None:
                response.file.close()
            slots.release()

    do_GET = do_HEAD = do_POST = _serve

    def do_PUT(self) -> None:  # noqa: N802
        self.send_error(405)

    do_DELETE = do_PATCH = do_OPTIONS = do_PUT


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address: str | None, app: App, fd: int | None = None):
        handler = type("BoundHandler", (Handler,), {"app": app})
        self.slots = threading.BoundedSemaphore(32)
        if fd is None:
            assert address is not None
            if os.path.exists(address) and stat.S_ISSOCK(os.lstat(address).st_mode):
                os.unlink(address)
            super().__init__(address, handler)
            os.chmod(address, 0o660)
        else:
            super().__init__("", handler, bind_and_activate=False)
            self.socket.close()
            self.socket = socket.socket(fileno=fd)
            if self.socket.family != socket.AF_UNIX:
                raise SystemExit("office-console: the activation socket must be AF_UNIX")


def activation_fd() -> int | None:
    """File descriptor passed by legatto-console.socket (sd_listen_fds protocol)."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return None
    if os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("office-console: expected exactly one activation socket")
    for key in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
        os.environ.pop(key, None)
    return 3


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="legatto-console", description="Office admin panel (admin.app/console/).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    serve = sub.add_parser("serve", help="serve on the systemd activation socket (or --listen)")
    serve.add_argument("--listen", default=None, help="unix socket path when not socket-activated")
    args = parser.parse_args(argv)
    if args.cmd == "serve":
        fd = activation_fd()
        if fd is None and not args.listen:
            raise SystemExit("office-console: no activation socket; use legatto-console.socket or --listen")
        app = App(Config.from_office_env())
        server = Server(args.listen, app, fd)
        log("serving" + (f" on {args.listen}" if args.listen else " on the activation socket"))
        try:
            server.serve_forever(poll_interval=1.0)
        except KeyboardInterrupt:
            pass
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
