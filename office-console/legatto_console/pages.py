"""HTML of the office console (Polish UI, everything escaped; one external script from assets.py)."""

from __future__ import annotations

from typing import Any, Iterable

from . import contract, people, qr, validate
from .htmlkit import BASE, Markup, h, icon, plural
from .pages_people import PeopleViews

NAV = (
    ("Biuro", (("", "Pulpit", "home"), ("osoby", "Osoby", "users"))),
    ("Ochrona", (("bezpieczenstwo", "Bezpieczeństwo", "shield"), ("odzyskiwanie", "Kopia i odzyskiwanie", "lifebuoy"))),
    ("Serwer", (("aktualizacje", "Aktualizacje", "package"), ("funkcje", "Funkcje", "toggle"),
                ("dostep", "Dostęp serwisowy", "wrench"))),
)

ONBOARDING_STEPS = (
    ("witaj", "Start"),
    ("kontakty", "Kontakty"),
    ("posel", "Konto Posła"),
    ("odzyskiwanie", "Pakiet odzyskiwania"),
    ("ustawienia", "Ustawienia"),
    ("zespol", "Zespół"),
    ("koniec", "Gotowe"),
)

RECOVERY_STEPS = ("Informacja", "Kod TOTP", "Hasło i pliki", "Potwierdzenie", "Gotowe")

FEATURE_INFO = {
    "ai": ("Asystent AI", "Treść zapytań i dokumentów trafia do wybranego niżej dostawcy modelu AI. Włączaj tylko po "
                          "decyzji administratora danych; zgoda dotyczy wyłącznie zaznaczonych dostawców."),
    "mcp": ("Serwer MCP", "Narzędzia AI na urządzeniach biura (Claude Code, Cursor, VS Code) łączą się z CRM w tailnecie. "
                          "Działa tylko przy włączonym asystencie AI."),
    "email": ("Powiadomienia e-mail", "Wysyłka e-maili z domeny biura przez dostawcę poczty."),
    "newsletter": ("Newsletter", "Wysyłka newslettera i synchronizacja odbiorców u wybranego niżej dostawcy; lista "
                                 "odbiorców i treść wysyłek trafiają do zaznaczonych dostawców."),
    "push": ("Powiadomienia push", "Powiadomienia w przeglądarce przez usługi push producentów przeglądarek."),
    "ics": ("Kalendarze ICS", "Pobieranie zewnętrznych kalendarzy wyłącznie z hostów podanych niżej."),
    "hibp": ("Sprawdzanie haseł (HIBP)", "Sprawdza, czy hasło konta CRM wyciekło; wysyłany jest tylko fragment skrótu."),
}

# Providers of the features in contract.FEATURE_PROVIDERS: name, where the data goes.
PROVIDER_INFO = {
    "anthropic": ("Anthropic (USA)", "api.anthropic.com; dane trafiają do USA (przekazanie poza EOG)."),
    "mistral": ("Mistral AI (UE, Francja)", "api.mistral.ai; dane przetwarzane w UE."),
    "getresponse": ("GetResponse", "api.getresponse.com; odbiorcy i treść wysyłek u operatora GetResponse."),
    "resend": ("Resend (USA)", "api.resend.com; odbiorcy i treść wysyłek trafiają do USA (przekazanie poza EOG)."),
}

PENDING_STATE = {
    "waiting-promotion": ("czeka na promocję kanału", "muted"),
    "waiting-delay": ("czeka (minimalne opóźnienie bezpieczeństwa)", "muted"),
    "waiting-approval": ("czeka na Twoją decyzję", "warn"),
    "waiting-window": ("zatwierdzone — czeka na okno instalacji", "ok"),
    "blocked-baseline": ("zablokowane — wymaga prac serwisowych", "bad"),
    "ready": ("gotowe do instalacji", "ok"),
    "rejected": ("odrzucone", "bad"),
    "expired": ("wygasło", "muted"),
}
UPD_STATE = {
    "ok": ("aktualne", "ok"), "pending": ("oczekuje wydanie", "warn"), "waiting": ("czeka na bramkę", "warn"),
    "installing": ("trwa instalacja", "warn"), "failed": ("instalacja nieudana", "bad"),
    "rb": ("wycofano wydanie", "bad"), "rej": ("wydanie odrzucone przez weryfikację", "bad"),
    "vuln": ("działa wersja ze znaną podatnością", "bad"), "stale": ("brak świeżego indeksu wydań", "bad"),
    "yanked": ("zainstalowane wydanie wycofane przez dostawcę", "bad"),
    "blocked-baseline": ("zablokowane — wymaga prac serwisowych", "bad"),
    "optout": ("automatyczne poprawki wyłączone", "warn"),
}
SIG_STATE = {"ok": ("podpis poprawny", "ok"), "bad": ("PODPIS NIEPOPRAWNY", "bad"), "none": ("brak podpisu", "warn")}
LOCKDOWN_MODE = {"normal": ("normalna praca", "ok"), "lockdown": ("BLOKADA TYMCZASOWA", "bad"),
                 "blackbox": ("CZARNA SKRZYNKA", "bad")}
REQUEST_LABELS = {
    "breakglass.enable": "Otwarcie dostępu serwisowego", "breakglass.disable": "Zamknięcie dostępu serwisowego",
    "update.approve": "Zatwierdzenie aktualizacji", "update.reject": "Odrzucenie aktualizacji",
    "update.rollback": "Wycofanie aktualizacji", "update.autosecurity": "Automatyczne poprawki bezpieczeństwa",
    "device.revoke": "Odłączenie urządzenia", "features.set": "Zmiana funkcji",
    "recovery.generate": "Pakiet odzyskiwania", "console.user.reset_totp": "Nowy kod do aplikacji",
    "console.user.password": "Hasło do panelu", "console.login": "Logowanie", "contacts.set": "Kogo powiadomić",
    "console.setup": "Pierwsze konto panelu", "console.onboarding": "Pierwsza konfiguracja",
    "recovery.confirm": "Potwierdzenie pakietu odzyskiwania", "lockdown.enable": "Blokada tymczasowa",
    "lockdown.disable": "Zdjęcie blokady tymczasowej", "lockdown.blackbox": "Czarna skrzynka",
    "export.start": "Eksport danych", "person.add": "Dodaj osobę", "person.import": "Połącz z osobą",
    "person.crm_create": "Konto w CRM", "person.crm_link": "Nowy link do CRM", "person.crm_reset_mfa": "Wyłączenie 2FA w CRM", "person.role.set": "Zmiana roli",
    "person.device.key": "Klucz urządzenia", "person.device.approve": "Zatwierdzenie urządzenia",
    "person.device.assign": "Przypisanie urządzenia", "person.revoke": "Odbieranie dostępu",
    "person.resume": "Koniec przerwy",
}
STATUS_LABELS = {"update": "Aktualizacje", "breakglass": "Dostęp serwisowy", "backup": "Kopia bazy (pg_dump)",
                 "restore-test": "Test odtworzenia", "intake": "Formularz strony", "publish": "Publikacja strony",
                 "worker": "Worker strony", "egress": "Ruch wychodzący", "audit": "Dziennik audytu",
                 "tls": "Certyfikat TLS", "health": "Monitoring", "lockdown": "Tryb bezpieczeństwa",
                 "export": "Eksport danych", "tailnet": "Urządzenia biura w sieci"}


class View(PeopleViews):
    """Per-request rendering context."""

    def __init__(self, tz: str, title: str, user: str | None = None, display_name: str | None = None,
                 csrf: str | None = None, flash: Iterable[tuple[str, str]] = (), *, crm_url: str | None = None,
                 lockdown: dict | None = None, onboarding_done: bool = True, idle_seconds: int = 0,
                 alerts: dict | None = None, role_label: str = ""):
        self.tz = tz
        self.title = title
        self.user = user
        self.display_name = display_name
        self.csrf = csrf
        self.flash = list(flash)
        self.crm_url = crm_url
        self.lockdown = lockdown if isinstance(lockdown, dict) else {}
        self.onboarding_done = onboarding_done
        self.idle_seconds = idle_seconds
        # Menu dots and the red banner: recovery_missing (no confirmed recovery pack), people_waiting
        # (something in „Osoby” waits for the admin), release_waiting (a release waits for a decision).
        self.alerts = alerts or {}
        self.role_label = role_label
        self._seq = 0

    def uid(self, base: str) -> str:
        """Element id unique within the page (several forms share field names)."""
        self._seq += 1
        return f"{base}-{self._seq}"

    # --- layout ------------------------------------------------------------------------------
    def t(self, utc_value: Any, seconds: bool = False) -> str:
        return h(validate.local_display(utc_value, self.tz, seconds))

    def flashes(self) -> str:
        icons = {"error": "alert", "warn": "alert", "ok": "check", "info": "info"}
        return "".join(f'<div class="flash {h(kind)}" role="{"alert" if kind == "error" else "status"}">'
                       f'{icon(icons.get(kind, "info"))}<div>{h(text)}</div></div>' for kind, text in self.flash)

    def head(self, title: str) -> str:
        return ('<!doctype html><html lang="pl"><head><meta charset="utf-8">'
                '<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">'
                '<meta name="robots" content="noindex,nofollow"><meta name="theme-color" content="#f6f7f9">'
                f"<title>{h(title)} — {h(self.title)}</title>"
                f'<link rel="stylesheet" href="{BASE}/static/app.css">'
                f'<script src="{BASE}/static/app.js" defer></script></head>')

    def brand(self, href: str | None = None) -> str:
        tag = f'a href="{h(href)}"' if href else "div"
        end = "a" if href else "div"
        return (f'<{tag} class="brand"><span class="logo" aria-hidden="true">L</span>'
                f'<span><b>Panel biura</b><small>{h(self.title)}</small></span></{end}>')

    def nav(self, active: str | None) -> str:
        mode = self.lockdown.get("mode")
        if not self.onboarding_done:
            items = [f'<a href="{BASE}/start" class="{"active" if active == "start" else ""}">{icon("sparkles")}'
                     "Pierwsza konfiguracja</a>",
                     f'<a href="{BASE}/bezpieczenstwo" class="alarm{" active" if active == "bezpieczenstwo" else ""}">'
                     f'{icon("shield")}Atak? Blokada</a>']
            return '<nav class="nav" aria-label="Menu">' + "".join(items) + "</nav>"
        parts = []
        for group, links in NAV:
            parts.append(f'<div class="group">{h(group)}</div>')
            for slug, label, ico in links:
                cls = ["active"] if slug == active else []
                dot = ""
                if slug == "bezpieczenstwo" and mode in ("lockdown", "blackbox"):
                    cls.append("alarm")
                    dot = '<span class="dot bad" title="blokada aktywna"></span>'
                elif slug == "odzyskiwanie" and self.alerts.get("recovery_missing"):
                    cls.append("alarm")
                    dot = '<span class="dot bad" title="brak pakietu odzyskiwania"></span>'
                elif slug == "osoby" and self.alerts.get("people_waiting"):
                    dot = f'<span class="dot" title="{h(self.alerts["people_waiting"])} — czeka na Ciebie"></span>'
                elif slug == "aktualizacje" and self.alerts.get("release_waiting"):
                    dot = '<span class="dot" title="aktualizacja czeka na decyzję"></span>'
                current = ' aria-current="page"' if slug == active else ""
                parts.append(f'<a href="{BASE}/{slug}" class="{" ".join(cls)}"{current}>{icon(ico)}{h(label)}{dot}</a>')
        return '<nav class="nav" aria-label="Menu">' + "".join(parts) + "</nav>"

    def page(self, title: str, body: str, active: str | None = None, intro: str = "", actions: str = "",
             heading: bool = True) -> str:
        if not self.user:
            return self.single(title, body)
        initials = "".join(part[0] for part in (self.display_name or self.user).split()[:2]).upper() or "?"
        crm = (f'<a class="btn secondary small" href="{h(self.crm_url)}" target="_blank" rel="noopener noreferrer">'
               f'{icon("external")}Otwórz CRM biura</a>' if self.crm_url else "")
        logout = (f'<form method="post" action="{BASE}/wyloguj">{self.csrf_field()}'
                  f'<button class="ghost small block" type="submit" data-busy-label="Wylogowywanie…">'
                  f'{icon("logout")}Wyloguj</button></form>')
        idle_form = (f'<form id="idle-logout" method="post" action="{BASE}/wyloguj" hidden>{self.csrf_field()}'
                     '<input type="hidden" name="powod" value="bezczynnosc"></form>'
                     '<div class="idle-toast" id="idle-toast" role="alert" hidden><span id="idle-toast-text"></span>'
                     '<button type="button" class="small secondary" id="idle-stay">Zostań zalogowany</button></div>')
        account = (f'<a class="btn ghost small block" href="{BASE}/moje-konto">{icon("key")}Moje konto (hasło, kod)</a>'
                   if self.onboarding_done else "")
        sidebar = (f'<aside class="sidebar" id="sidebar">{self.brand(BASE + "/")}{self.nav(active)}'
                   f'<div class="sidebar-foot">{crm}<div class="who"><span class="avatar" aria-hidden="true">'
                   f'{h(initials)}</span><span><b>{h(self.display_name or self.user)}</b>'
                   f'<small>{h(self.role_label or self.user)}</small></span></div>{account}{logout}</div></aside>')
        mobilebar = ('<div class="mobilebar"><label for="nav-toggle" class="menu" aria-label="Otwórz menu">'
                     f'{icon("menu")}</label>{self.brand(BASE + "/")}'
                     + (f'<a class="btn secondary small" href="{h(self.crm_url)}" target="_blank" '
                        f'rel="noopener noreferrer" aria-label="Otwórz CRM biura">{icon("external")}CRM</a>'
                        if self.crm_url else "") + "</div>")
        banner = ""
        mode = self.lockdown.get("mode")
        if mode == "lockdown":
            banner = (f'<div class="banner" role="alert"><span>{icon("lock")} Blokada tymczasowa od '
                      f'{self.t(self.lockdown.get("since"))}: CRM jest zamknięty dla wszystkich.</span>'
                      f'<a href="{BASE}/bezpieczenstwo">Zarządzaj blokadą</a></div>')
        if self.alerts.get("recovery_missing") and self.onboarding_done:
            banner += (f'<div class="banner" role="alert"><span>{icon("alert")} Pakiet odzyskiwania nie jest '
                       "zapisany. Bez niego biuro straci dostęp po awarii albo zgubieniu telefonów.</span>"
                       f'<a href="{BASE}/odzyskiwanie/pakiet">Zapisz pakiet teraz →</a></div>')
        head_html = (f'<div class="page-head"><div><h1>{h(title)}</h1>'
                     + (f"<p>{intro}</p>" if intro else "") + "</div>"
                     + (f'<div class="row-actions">{actions}</div>' if actions else "") + "</div>") if heading else ""
        idle_attrs = (f' data-idle="{self.idle_seconds}" data-ping="{BASE}/ping"' if self.idle_seconds else "")
        return (self.head(title) + f"<body{idle_attrs}>"
                '<input type="checkbox" id="nav-toggle" aria-hidden="true" tabindex="-1">'
                f'<div class="shell">{sidebar}<label for="nav-toggle" class="scrim" aria-hidden="true"></label>'
                f'<div class="content">{mobilebar}{banner}<main id="main">{self.flashes()}{head_html}{body}</main>'
                f"</div></div>{idle_form}</body></html>")

    def single(self, title: str, body: str, *, wide: bool = False, clear_activity: bool = True,
               extra_class: str = "") -> str:
        attrs = " data-clear-activity" if clear_activity else ""
        cls = f' class="{h(extra_class)}"' if extra_class else ""
        return (self.head(title) + f"<body{attrs}{cls}><div class=\"single\"><div class=\"box{' wide' if wide else ''}\">"
                f"{self.brand()}<h1>{h(title)}</h1>{self.flashes()}{body}</div></div></body></html>")

    def csrf_field(self) -> str:
        return f'<input type="hidden" name="csrf" value="{h(self.csrf)}">' if self.csrf else ""

    def totp_input(self) -> str:
        a = self.uid("totp")
        return (f'<div class="field totp-field"><label for="{a}">Kod TOTP</label>'
                f'<input class="totp" id="{a}" name="totp" type="text" inputmode="numeric" pattern="[0-9]{{6}}" '
                'maxlength="6" autocomplete="one-time-code" placeholder="000000" required></div>')

    def form(self, action: str, inner: str, button: str, *, totp: bool = True, style: str = "",
             busy: str = "Trwa…", back: str | None = None, note: str = "", inline: bool = False) -> str:
        cls = f' class="{style}"' if style else ""
        hidden_back = f'<input type="hidden" name="back" value="{h(back)}">' if back else ""
        busy_note = f'<p class="busy-note" hidden>{h(note)}</p>' if note else ""
        submit = f'<button type="submit"{cls} data-busy-label="{h(busy)}">{h(button)}</button>'
        if inline:
            return (f'<form method="post" action="{BASE}/{action}">{self.csrf_field()}{hidden_back}{inner}'
                    f'{submit}</form>')
        return (f'<form method="post" action="{BASE}/{action}">{self.csrf_field()}{hidden_back}{inner}'
                f'<div class="actions">{self.totp_input() if totp else ""}{submit}</div>{busy_note}</form>')

    def field(self, label: str, control: str, hint: str = "") -> str:
        return (f'<div class="field"><label for="{h(self._last_id(control))}">{h(label)}</label>{control}'
                + (f'<p class="hint">{hint}</p>' if hint else "") + "</div>")

    @staticmethod
    def _last_id(control: str) -> str:
        marker = 'id="'
        start = control.find(marker)
        if start < 0:
            return ""
        start += len(marker)
        return control[start:control.find('"', start)]

    @staticmethod
    def badge(text: str, cls: str) -> str:
        return f'<span class="badge {h(cls)}">{h(text)}</span>'

    @staticmethod
    def table(headers: Iterable[str], rows: Iterable[Iterable[Any]], *, empty: str = "Brak wpisów.",
              actions_last: bool = False) -> str:
        """Rows are already-escaped HTML cells; on phones every row becomes a labelled card."""
        headers = list(headers)
        body = []
        for row in rows:
            cells = []
            for index, cell in enumerate(row):
                label = headers[index] if index < len(headers) else ""
                cls = ' class="cell-actions"' if actions_last and index == len(headers) - 1 else ""
                cells.append(f'<td data-label="{h(label)}"{cls}>{cell}</td>')
            body.append("<tr>" + "".join(cells) + "</tr>")
        if not body:
            return f'<div class="card"><p class="muted">{h(empty)}</p></div>'
        head = "".join(f"<th>{h(x)}</th>" for x in headers)
        return f'<div class="table-wrap"><table class="stack"><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>'

    @staticmethod
    def qr_block(data: str, caption: str) -> str:
        try:
            svg = qr.svg(data, "M", title=caption)
        except qr.DataTooLong:
            return f"<p class=\"bad\">Dane zbyt długie na kod QR: {h(caption)}</p>"
        return f'<figure class="qr">{svg}<figcaption>{h(caption)}</figcaption></figure>'

    def secret_words(self, value: str, label: str) -> str:
        sid = self.uid("secret")
        return (f'<div class="secret-box"><p class="secret words blurred" id="{sid}" data-value="{h(value)}" '
                f'aria-label="{h(label)}">{h(value)}</p>'
                f'<div class="row-actions" data-js-only hidden><button type="button" class="secondary small" '
                f'data-reveal="{sid}" aria-pressed="false">Pokaż</button>'
                f'<button type="button" class="secondary small" data-copy="{sid}">Kopiuj</button></div></div>')

    @staticmethod
    def stepper(steps: Iterable[tuple[str, str | None]], current: int) -> str:
        items = []
        for index, (label, href) in enumerate(steps):
            state = "current" if index == current else "done" if index < current else ""
            mark = "✓" if index < current else str(index + 1)
            inner = f'<span class="n">{mark}</span><span class="label">{h(label)}</span>'
            cell = f'<a href="{h(href)}">{inner}</a>' if href else f"<span>{inner}</span>"
            aria = ' aria-current="step"' if index == current else ""
            items.append(f'<li class="{state}"{aria}>{cell}</li>')
        return '<ol class="steps">' + "".join(items) + "</ol>"

    # --- login and setup ------------------------------------------------------------------------------
    def login(self, pre_csrf: str, login_value: str = "", setup_available: bool = False) -> str:
        setup = (f'<div class="flash info">{icon("info")}<div>Panel nie ma jeszcze konta administratora. '
                 f'<a href="{BASE}/konfiguracja">Załóż pierwsze konto</a> kodem jednorazowym od dostawcy.</div></div>'
                 if setup_available else "")
        body = (setup + f'<div class="card"><form method="post" action="{BASE}/logowanie">'
                f'<input type="hidden" name="csrf" value="{h(pre_csrf)}">'
                '<div class="field"><label for="login">Login</label><input id="login" name="login" type="text" '
                f'autocomplete="username" autocapitalize="none" spellcheck="false" value="{h(login_value)}" required '
                'maxlength="41"></div>'
                '<div class="field"><label for="password">Hasło</label><input id="password" name="password" '
                'type="password" autocomplete="current-password" required maxlength="256"></div>'
                '<div class="field"><label for="totp">Kod z aplikacji uwierzytelniającej (TOTP)</label>'
                '<input class="totp" id="totp" name="totp" type="text" inputmode="numeric" pattern="[0-9]{6}" '
                'maxlength="6" autocomplete="one-time-code" placeholder="000000" required></div>'
                '<button type="submit" class="block" data-busy-label="Sprawdzanie kodu…">Zaloguj</button></form></div>'
                '<p class="hint">Każda operacja w panelu wymaga nowego kodu TOTP; kod użyty raz nie zadziała ponownie. '
                'Po 5 minutach bez aktywności panel wyloguje Cię automatycznie.</p>')
        return self.single("Logowanie", body)

    def setup(self, pre_csrf: str) -> str:
        body = (
            '<div class="card"><p>Pierwsze konto administratora zakładasz kodem jednorazowym, który podaje dostawca '
            'przy instalacji (ważny 24 godziny). Strona działa tylko z urządzenia biura. Hasło wybierasz sam — '
            'dostawca go nie zna.</p>'
            f'<form method="post" action="{BASE}/konfiguracja"><input type="hidden" name="csrf" value="{h(pre_csrf)}">'
            '<div class="field"><label for="code">Kod konfiguracji</label><input id="code" name="code" type="text" '
            'required maxlength="24" autocomplete="off" autocapitalize="characters" spellcheck="false" '
            'placeholder="XXXX-XXXX-XXXX-XXXX"></div>'
            '<div class="field"><label for="login">Login</label>'
            '<input id="login" name="login" type="text" required maxlength="41" autocomplete="username" '
            'autocapitalize="none" spellcheck="false"><p class="hint">Małe litery, np. jan.kowalski.</p></div>'
            '<div class="field"><label for="display_name">Imię i nazwisko</label>'
            '<input id="display_name" name="display_name" type="text" required maxlength="80"></div>'
            '<div class="field"><label for="password">Hasło</label>'
            '<input id="password" name="password" type="password" required minlength="12" maxlength="256" '
            'autocomplete="new-password"><p class="hint">Co najmniej 12 znaków.</p></div>'
            '<div class="field"><label for="password2">Powtórz hasło</label>'
            '<input id="password2" name="password2" type="password" required minlength="12" maxlength="256" '
            'autocomplete="new-password"></div>'
            '<button type="submit" class="block" data-busy-label="Zakładanie konta…">Załóż konto</button>'
            "</form></div>")
        return self.single("Pierwsze konto panelu", body)

    def my_account(self, forced: bool) -> str:
        intro = (f'<div class="flash info">{icon("info")}<div>Hasło startowe ustawił inny administrator. Ustaw własne '
                 "hasło, aby korzystać z panelu. Wymyśl inne niż do CRM.</div></div>" if forced else "")
        inner = ('<div class="field"><label for="current">Obecne hasło</label><input id="current" name="current" '
                 'type="password" required maxlength="256" autocomplete="current-password"></div>'
                 '<div class="field"><label for="new">Nowe hasło</label><input id="new" name="new" '
                 'type="password" required minlength="12" maxlength="256" autocomplete="new-password">'
                 '<p class="hint">Co najmniej 12 znaków.</p></div>'
                 '<div class="field"><label for="new2">Powtórz nowe hasło</label><input id="new2" name="new2" '
                 'type="password" required minlength="12" maxlength="256" autocomplete="new-password"></div>')
        body = (intro + '<div class="card"><h2>Hasło do panelu</h2>'
                + self.form("moje-konto/haslo", inner, "Zmień hasło", busy="Zapisywanie…") + "</div>")
        if not forced:
            body += ('<div class="card"><h2>Kod z aplikacji uwierzytelniającej</h2>'
                     "<p>Nowy telefon albo nowa aplikacja? Wygeneruj nowy kod: stary przestanie działać od razu, a "
                     "nowy zeskanujesz na następnym ekranie. Potwierdzasz go jeszcze starym kodem.</p>"
                     + self.form("moje-konto/kod", "", "Nowy kod do aplikacji", style="secondary",
                                 busy="Generowanie…") + "</div>")
        return self.page("Moje konto", body, active="moje-konto",
                         intro="Twoje hasło do panelu i kod z aplikacji uwierzytelniającej.")

    # --- dashboard ------------------------------------------------------------------------------------
    def dashboard(self, statuses: dict[str, dict | None], now: float, todo: list[dict], counts: dict) -> str:
        """Pulpit: things to do (at most four, fixed priority), four state tiles, shortcuts, technical cards."""
        first = (self.display_name or "").split()[0] if (self.display_name or "").split() else ""
        if todo:
            items = []
            for index, item in enumerate(todo[:4]):
                mark = ("bad", "!") if item.get("level") == "bad" else ("warn", str(index + 1)) \
                    if item.get("level") == "warn" else ("", str(index + 1))
                style = "" if item.get("level") == "bad" else "secondary "
                items.append(f'<li><span class="n {mark[0]}">{h(mark[1])}</span><span class="t"><b>{h(item["title"])}</b>'
                             f'<span>{h(item["text"])}</span></span>'
                             f'<a class="btn {style}small" href="{BASE}/{h(item["href"])}">{h(item["button"])}</a></li>')
            more = (f'<p class="hint" style="margin-top:.6rem">Jeszcze {len(todo) - 4} — zobaczysz je po załatwieniu '
                    "tych wyżej.</p>" if len(todo) > 4 else "")
            todo_html = (f'<div class="card"><div class="card-head"><h2>Do zrobienia</h2>'
                         f'{self.badge(plural(len(todo), "sprawa", "sprawy", "spraw"), "warn")}'
                         f'</div><ol class="next">{"".join(items)}</ol>{more}</div>')
        else:
            todo_html = (f'<div class="flash ok">{icon("check")}<div><strong>Nic nie czeka.</strong> Serwer działa.'
                         "</div></div>")
        problems = [STATUS_LABELS.get(name, name) for name in contract.STATUS_FILES
                    if isinstance(statuses.get(name), dict) and statuses[name].get("ok") is False
                    and name not in ("lockdown", "export")]
        health = statuses.get("health") or {}
        server = (("Wymaga uwagi", "warn", "zobacz szczegóły niżej") if problems else
                  ("Działa", "ok", "sprawdzono " + self.t(health.get("ts")) if health.get("ts") else "stan z ostatnich minut"))
        pg = (statuses.get("backup") or {}).get("pgdump") or {}
        restore = statuses.get("restore-test") or {}
        backup_ok = (statuses.get("backup") or {}).get("ok") is True
        backup = ((self.t(pg.get("last_ok_at")) if pg.get("last_ok_at") else "brak", "ok" if backup_ok else "warn",
                   "test odtworzenia: " + (self.t(restore.get("last_run_at")) if restore.get("last_run_at") else "brak")))
        bg = statuses.get("breakglass") or {}
        access = (("Otwarty do " + validate.local_display(bg.get("expires_at"), self.tz), "warn",
                   "dostawca może się zalogować") if bg.get("active") else ("Zamknięty", "ok", "dostawca nie ma dostępu"))
        waiting = counts.get("waiting", 0)
        people_tile = (plural(counts.get("people", 0), "osoba", "osoby", "osób") + " · "
                       + plural(counts.get("devices", 0), "urządzenie", "urządzenia", "urządzeń"), "",
                       plural(waiting, "urządzenie czeka", "urządzenia czekają", "urządzeń czeka") if waiting
                       else "nic nie czeka")
        tiles = "".join(
            f'<div class="tile"><div class="k">{icon(ico)}{h(label)}</div><div class="v {cls}">{value}</div>'
            f'<div class="hint{" warn" if label == "Osoby" and waiting else ""}">{h(hint)}</div></div>'
            for ico, label, (value, cls, hint) in (
                ("shield", "Serwer", (h(server[0]), server[1], server[2])),
                ("lifebuoy", "Kopia danych", backup),
                ("wrench", "Dostęp serwisowy", (h(access[0]), access[1], access[2])),
                ("users", "Osoby", (h(people_tile[0]), "", people_tile[2]))))
        quick = ('<div class="grid-2">'
                 f'<a class="card" href="{BASE}/osoby/dodaj"><h2>{icon("user-plus")} Dodaj osobę</h2>'
                 '<p class="muted">Nowy pracownik albo administrator: konto, telefon, karta do wydruku.</p></a>'
                 f'<a class="card" href="{BASE}/osoby"><h2>{icon("user-x")} Zgubiony telefon? Ktoś odchodzi?</h2>'
                 '<p class="muted">Odbierz dostęp od razu: urządzenie albo całą osobę.</p></a>'
                 f'<a class="card danger-link" href="{BASE}/bezpieczenstwo"><h2>{icon("alert")} Podejrzenie ataku?</h2>'
                 '<p class="muted">Zamknij CRM dla wszystkich jednym przyciskiem.</p></a></div>')
        cards = []
        for name in contract.STATUS_FILES:
            doc = statuses.get(name)
            title = STATUS_LABELS.get(name, name)
            if doc is None:
                if name == "export":
                    continue
                cards.append(f'<div class="card stat"><h2>{h(title)} {self.badge("brak danych", "muted")}</h2>'
                             '<p class="hint">Komponent jeszcze nie zgłosił stanu.</p></div>')
                continue
            ok = doc.get("ok") is True
            try:
                seconds = int(now - validate.parse_utc(doc.get("ts", "")))
                age = f"aktualizacja {self.t(doc.get('ts'))}" + (" — <span class=\"warn\">dane starsze niż doba</span>"
                                                                 if seconds > 86400 else "")
            except (TypeError, ValueError):
                age = "brak znacznika czasu"
            label, cls = ("OK", "ok") if ok else ("UWAGA", "bad")
            if name == "lockdown":
                label, cls = LOCKDOWN_MODE.get(doc.get("mode"), (str(doc.get("mode")), "muted"))
            cards.append(f'<div class="card stat"><h2>{h(title)} {self.badge(label, cls)}</h2>'
                         f'<dl class="kv">{self.status_details(name, doc)}</dl><p class="hint">{age}</p></div>')
        details = (f'<details class="more" id="szczegoly"{" open" if problems else ""}><summary>Szczegóły techniczne '
                   f'serwera (dla dostawcy){": wymaga uwagi — " + h(", ".join(problems)) if problems else ""}</summary>'
                   f'<div class="grid">{"".join(cards)}</div></details>')
        body = (todo_html + '<div class="section-title">Stan biura</div>' + f'<div class="tiles">{tiles}</div>'
                + '<div class="section-title">Na skróty</div>' + quick + details)
        return self.page(f"Dzień dobry, {first}" if first else "Dzień dobry", body, active="",
                         intro="Tu widzisz, co zrobić teraz i czy serwer biura działa.")

    def status_details(self, name: str, d: dict) -> str:
        rows: list[tuple[str, str]] = []

        def add(label: str, value: Any) -> None:
            rows.append((label, h(value) if not isinstance(value, Markup) else str(value)))

        if name == "update":
            installed = d.get("installed") or {}
            add("Wersja", installed.get("version", "—"))
            add("Kanał", d.get("channel", "—"))
            add("Podpis", Markup(self.badge(*SIG_STATE.get(d.get("sig"), (d.get("sig", "—"), "muted")))))
            add("Stan", Markup(self.badge(*UPD_STATE.get(d.get("upd"), (d.get("upd", "—"), "muted")))))
            add("Oczekujące", len(d.get("pending") or []))
        elif name == "breakglass":
            add("Okno", "OTWARTE do " + validate.local_display(d.get("expires_at"), self.tz) if d.get("active")
                else "zamknięte")
        elif name == "backup":
            pg = d.get("pgdump") or {}
            add("pg_dump", pg.get("state", "—"))
            add("Ostatni udany", validate.local_display(pg.get("last_ok_at"), self.tz))
            add("Okno Hetzner (UTC)", d.get("hetzner_window", "—"))
        elif name == "restore-test":
            add("Wynik", d.get("state", "—"))
            add("Ostatni test", validate.local_display(d.get("last_run_at"), self.tz))
        elif name == "intake":
            add("Ostatnie pobranie", validate.local_display(d.get("last_ok_at"), self.tz))
            add("Zaległe / błędy / kwarantanna", f"{d.get('backlog', '—')} / {d.get('failed', '—')} / "
                                                  f"{d.get('quarantined', '—')}")
        elif name in ("publish", "worker"):
            add("Stan", d.get("state", "—"))
            add("Ostatnio", validate.local_display(d.get("last_ok_at") or d.get("deployed_at"), self.tz))
        elif name == "egress":
            add("Tryb", {"observe": "obserwacja", "enforce": "egzekwowanie"}.get(d.get("mode"), d.get("mode", "—")))
            add("Odrzucone (5 min)", d.get("denied_5m", "—"))
        elif name == "audit":
            add("Wpisów", d.get("seq", "—"))
            add("Łańcuch", "spójny" if d.get("chain_ok") else "USZKODZONY")
            add("Sprawdzono", validate.local_display(d.get("verified_at"), self.tz))
        elif name == "tls":
            add("Ważny do", validate.local_display(d.get("not_after"), self.tz))
            add("Dni", d.get("days_left", "—"))
        elif name == "health":
            add("Monitoring", {"up": "działa", "down": "AWARIA"}.get(d.get("status"), d.get("status", "—")))
        elif name == "lockdown":
            add("Od", validate.local_display(d.get("since"), self.tz) if d.get("since") else "—")
            add("Czarna skrzynka", "gotowa do użycia" if d.get("blackbox_available") else "nieskonfigurowana")
        elif name == "tailnet":
            counts = ["—" if d.get(k) is None else d[k] for k in ("reachable", "online")]
            add("Połączone / włączone", f"{counts[0]} / {counts[1]}")
            if d.get("alarm"):
                add("Bez połączenia z serwerem", f"{len(d['alarm'])} — dostawca dostał powiadomienie")
        elif name == "export":
            add("Stan", {"idle": "brak", "running": "w toku", "ready": "gotowy do pobrania", "failed": "nieudany"}
                .get(d.get("state"), d.get("state", "—")))
            add("Ostatni", validate.local_display(d.get("finished_at") or d.get("started_at"), self.tz))
        return "".join(f"<dt>{h(label)}</dt><dd>{value}</dd>" for label, value in rows)

    # --- releases ----------------------------------------------------------------------------------------
    def releases(self, update: dict | None, pending: list[dict], history: list[dict]) -> str:
        if update is None:
            return self.page("Aktualizacje", '<div class="card"><p class="muted">Brak danych aktualizatora.</p></div>',
                             active="aktualizacje")
        installed = update.get("installed") or {}
        auto = update.get("auto_security") or {}
        last = update.get("last_check") or {}
        sig = SIG_STATE.get(update.get("sig"), (update.get("sig", "—"), "muted"))
        upd = UPD_STATE.get(update.get("upd"), (update.get("upd", "—"), "muted"))
        top = (f'<div class="card"><dl class="kv"><dt>Zainstalowana wersja</dt><dd>{h(installed.get("version", "—"))} '
               f'(sekwencja {h(installed.get("sequence", "—"))}, od {self.t(installed.get("installed_at"))})</dd>'
               f'<dt>Skrót manifestu</dt><dd><code>{h(installed.get("manifest_sha256", "—"))}</code></dd>'
               f'<dt>Kanał</dt><dd>{h(update.get("channel", "—"))}</dd>'
               f'<dt>Weryfikacja podpisu</dt><dd>{self.badge(*sig)}</dd>'
               f'<dt>Stan</dt><dd>{self.badge(*upd)}</dd>'
               f'<dt>Ostatnie sprawdzenie</dt><dd>{self.t(last.get("ts"))} '
               f'{self.badge("OK", "ok") if last.get("ok") else self.badge("błąd", "bad")}</dd></dl></div>')
        policy_allows = auto.get("policy") is not False
        optout = bool(auto.get("admin_optout"))
        if not policy_allows:
            auto_html = "<p>Polityka serwera wyłącza automatyczne poprawki bezpieczeństwa.</p>"
        else:
            state = "wyłączone przez biuro" if optout else "włączone"
            auto_html = (f"<p>Poprawki bezpieczeństwa instalują się same w nocnym oknie instalacji. Obecnie: "
                         f"<strong>{h(state)}</strong>. Wyłączenie widzi dostawca w monitoringu.</p>"
                         + self.form("aktualizacje/autosecurity",
                                     f'<input type="hidden" name="enabled" value="{"true" if optout else "false"}">',
                                     "Włącz automatyczne poprawki" if optout else "Wyłącz automatyczne poprawki",
                                     style="" if optout else "danger", busy="Zapisywanie…"))
        body = [top]
        if update.get("yanked") or update.get("upd") == "yanked":
            reason = update.get("yanked_reason")
            body.append(f'<div class="flash error" role="alert">{icon("alert")}<div><strong>Zainstalowane wydanie '
                        f'{h(installed.get("version", "—"))} zostało wycofane przez dostawcę.</strong> '
                        + (f'Powód: {h(reason)}. ' if reason else "")
                        + "Serwer nie wycofuje go sam. Nowsze wydanie zainstaluje się zwykłą drogą, gdy będzie "
                          "dostępne; możesz też wycofać się do poprzedniej wersji poniżej albo skontaktować się "
                          "z dostawcą.</div></div>")
        body += [f'<div class="section-title">Automatyczne poprawki bezpieczeństwa</div><div class="card">{auto_html}</div>',
                 '<div class="section-title">Oczekujące wydania</div>']
        if not pending:
            body.append('<div class="card"><p class="muted">Brak oczekujących wydań.</p></div>')
        for item in pending:
            body.append(self.pending_card(item))
        rollback_to = self.uid("to")
        body.append('<div class="section-title">Wycofanie</div><div class="card danger-zone"><p>Przywraca poprzednią '
                    'wersję obrazów, konfiguracji i programów. Baza danych zostaje bez zmian. Wycofanie poniżej poprawki '
                    'bezpieczeństwa oznacza pracę na wersji ze znaną podatnością.</p>'
                    + self.form("aktualizacje/wycofaj",
                                self.field("Wersja docelowa (puste = poprzednia)",
                                           f'<input id="{rollback_to}" name="to" type="text" maxlength="64" '
                                           'placeholder="np. 1.4.2">'),
                                "Wycofaj wydanie", style="danger", busy="Wycofywanie…",
                                note="Wycofanie trwa kilka minut. Nie zamykaj strony.")
                    + "</div>")
        body.append('<div class="section-title">Historia</div>' + self.audit_table(history, ("version", "from_version",
                                                                                              "type", "code")))
        return self.page("Aktualizacje", "".join(body), active="aktualizacje",
                         intro="Aktualizacje oprogramowania serwera: poprawki bezpieczeństwa i nowe funkcje.")

    def pending_card(self, item: dict) -> str:
        detail = item.get("_detail") or {}
        version = item.get("version", "?")
        state = PENDING_STATE.get(item.get("state"), (item.get("state", "?"), "muted"))
        kind = {"security": "poprawka bezpieczeństwa", "feature": "zmiana funkcjonalna"}.get(item.get("type"),
                                                                                             item.get("type", "?"))
        rows = [f'<dt>Typ</dt><dd>{h(kind)}</dd>', f'<dt>Stan</dt><dd>{self.badge(*state)}</dd>',
                f'<dt>Skrót manifestu</dt><dd><code>{h(item.get("manifest_sha256", "—"))}</code></dd>',
                f'<dt>Najwcześniejsza instalacja</dt><dd>{self.t(item.get("earliest_install_at"))}</dd>']
        verify = detail.get("verify") if isinstance(detail.get("verify"), dict) else None
        if verify is not None:
            rows.append(f'<dt>Weryfikacja</dt><dd>{self.badge("poprawna", "ok") if verify.get("ok") else self.badge("NIEUDANA", "bad")} '
                        f'<span class="hint">{h(verify.get("detail") or verify.get("code") or "")}</span></dd>')
        signers = detail.get("signers") if isinstance(detail.get("signers"), dict) else {}
        if signers:
            text = "; ".join(f"{k}: {', '.join(map(str, v))}" for k, v in signers.items() if isinstance(v, list) and v)
            rows.append(f"<dt>Podpisy</dt><dd>{h(text)}</dd>")
        attestation = detail.get("canary_attestation")
        if isinstance(attestation, dict):
            rows.append(f'<dt>Test canary</dt><dd>{h(attestation.get("result"))}</dd>')
        url = item.get("changelog_url") or detail.get("changelog_url")
        if isinstance(url, str) and url.startswith("https://"):
            rows.append(f'<dt>Lista zmian</dt><dd><a href="{h(url)}" rel="noopener noreferrer">{h(url)}</a></dd>')
        parts = [f'<div class="card"><div class="card-head"><h2>Wydanie {h(version)}</h2>{self.badge(*state)}</div>'
                 f'<dl class="kv">{"".join(rows)}</dl>']
        advisories = detail.get("advisories") if isinstance(detail.get("advisories"), list) else []
        if advisories:
            parts.append("<h3>Poprawki bezpieczeństwa</h3><ul>" + "".join(
                f"<li><strong>{h(a.get('id'))}</strong> ({h(a.get('severity'))}): {h(a.get('summary'))}</li>"
                for a in advisories if isinstance(a, dict)) + "</ul>")
        notes = detail.get("notes_md")
        if isinstance(notes, str) and notes.strip():
            parts.append(f"<h3>Opis zmian</h3><pre>{h(notes[:65536])}</pre>")
        egress = detail.get("egress") if isinstance(detail.get("egress"), dict) else None
        widening = item.get("egress_widening") or (egress or {}).get("widening")
        if widening:
            added = (egress or {}).get("added") or []
            parts.append('<h3 class="warn">Poszerzenie ruchu wychodzącego — wymaga Twojej zgody</h3>'
                         + self.table(("Rola", "Host", "Port"),
                                      ((h(a.get("role")), f"<code>{h(a.get('host'))}</code>", h(a.get("port")))
                                       for a in added if isinstance(a, dict))))
        approval = detail.get("approval")
        rejection = detail.get("rejection")
        if isinstance(approval, dict):
            when = (" — instalacja teraz, bez czekania na okno nocne" if approval.get("install_now") else
                    " (nie wcześniej niż " + self.t(approval.get("not_before")) + ")" if approval.get("not_before")
                    else "")
            parts.append(f'<p class="ok">Zatwierdzone {self.t(approval.get("ts"))}{when}.</p>')
        if isinstance(rejection, dict):
            parts.append(f'<p class="bad">Odrzucone {self.t(rejection.get("ts"))}: {h(rejection.get("reason"))}</p>')
        if item.get("state") not in ("expired",) and isinstance(item.get("manifest_sha256"), str):
            hidden = (f'<input type="hidden" name="release" value="{h(version)}">'
                      f'<input type="hidden" name="manifest_sha256" value="{h(item.get("manifest_sha256"))}">')
            if not isinstance(approval, dict):
                nb = self.uid("nb")
                parts.append('<h3>Zatwierdzenie</h3>' + self.form(
                    "aktualizacje/zatwierdz", hidden + self.field(
                        "Nie wcześniej niż (czas lokalny, opcjonalnie)",
                        f'<input id="{nb}" name="not_before" type="datetime-local">'),
                    "Zatwierdź wydanie (instalacja w oknie nocnym)", busy="Zatwierdzanie…"))
                parts.append('<p class="hint"><strong>Zainstaluj teraz</strong> pomija tylko nocne okno instalacji: '
                             'instalacja rusza zaraz po zatwierdzeniu. Nie omija obowiązkowego opóźnienia kanału '
                             '(„Najwcześniejsza instalacja” wyżej), weryfikacji podpisów ani zgody na ruch wychodzący — '
                             'jeśli opóźnienie jeszcze trwa, instalacja ruszy zaraz po jego upływie. Na czas '
                             'instalacji (kilka minut) CRM jest niedostępny.</p>'
                             + self.form("aktualizacje/zatwierdz", hidden + '<input type="hidden" name="install_now" '
                                         'value="true">', "Zatwierdź i zainstaluj teraz", style="secondary",
                                         busy="Zatwierdzanie…"))
            if not isinstance(rejection, dict):
                rr = self.uid("rr")
                parts.append('<h3>Odrzucenie</h3>' + self.form(
                    "aktualizacje/odrzuc", hidden + self.field(
                        "Powód odrzucenia (opcjonalnie)", f'<input id="{rr}" name="reason" type="text" maxlength="500">'),
                    "Odrzuć wydanie", style="danger", busy="Odrzucanie…"))
        parts.append("</div>")
        return "".join(parts)

    def audit_table(self, entries: list[dict], keys: tuple[str, ...]) -> str:
        rows = []
        for e in entries:
            params = e.get("params") if isinstance(e.get("params"), dict) else {}
            actor = e.get("actor") if isinstance(e.get("actor"), dict) else {}
            shown = ", ".join(f"{k}={params[k]}" for k in keys if k in params)
            rows.append((self.t(e.get("ts"), True), f"<code>{h(e.get('event'))}</code>",
                         f"{h(actor.get('kind'))}:{h(actor.get('id'))}"
                         + ((" @ " + h(e.get("node"))) if e.get("node") else ""),
                         h(shown), f'<span class="muted">#{h(e.get("seq"))}</span>'))
        return self.table(("Czas", "Zdarzenie", "Kto", "Szczegóły", "Wpis"), rows)

    # --- break-glass ------------------------------------------------------------------------------------------
    def extension_note(self, extended: object) -> str:
        """The vendor's one-time extension of the bootstrap window (legatto-breakglass extend-bootstrap)."""
        if not isinstance(extended, dict):
            return ""
        by = extended.get("actor") if isinstance(extended.get("actor"), dict) else {}
        return (f'<p>Dostawca ({h(by.get("id"))}) jednorazowo przedłużył to okno pierwszej instalacji '
                f'o {h(extended.get("hours"))} h ({self.t(extended.get("at"))}); wcześniej kończyło się '
                f'{self.t(extended.get("expires_at_before"))}. Powód: {h(extended.get("reason"))}</p>')

    def access(self, bg: dict | None, summaries: list[dict], history: list[dict]) -> str:
        parts = []
        if bg and bg.get("active"):
            actor = bg.get("actor") if isinstance(bg.get("actor"), dict) else {}
            dr = self.uid("dr")
            parts.append(f'<div class="card"><div class="card-head"><h2>Dostęp serwisowy jest otwarty</h2>'
                         f'{self.badge("OTWARTY", "warn")}</div>'
                         f'<p>Do <strong>{self.t(bg.get("expires_at"))}</strong> (od {self.t(bg.get("started_at"))}, '
                         f'otworzył {h(actor.get("id"))}).</p><p>Powód: {h(bg.get("reason"))}</p>'
                         + self.extension_note(bg.get("extended"))
                         + self.form("dostep/zamknij", self.field(
                             "Uwagi przy zamknięciu (opcjonalnie)",
                             f'<input id="{dr}" name="reason" type="text" maxlength="500">'),
                             "Zamknij dostęp teraz", style="danger", busy="Zamykanie…") + "</div>")
        else:
            hours = "".join(f'<option value="{n}"{" selected" if n == 2 else ""}>{n} h</option>'
                            for n in range(contract.BREAKGLASS_HOURS_MIN, contract.BREAKGLASS_HOURS_MAX + 1))
            parts.append(
                '<div class="card"><div class="card-head"><h2>Dostęp serwisowy jest zamknięty</h2>'
                f'{self.badge("zamknięty", "ok")}</div><p>Dostawca nie ma SSH ani dostępu do tego panelu. Otwórz dostęp '
                'tylko na prośbę dostawcy, na tyle godzin, ile potrzeba. Okno zamknie się samo; wszystkie logowania i '
                'polecenia trafią do dziennika audytu.</p>'
                + self.form("dostep/otworz",
                            self.field("Czas trwania", f'<select id="hours" name="hours">{hours}</select>')
                            + self.field(f"Powód (widoczny w dzienniku, {contract.BREAKGLASS_REASON_MIN}–"
                                         f"{contract.BREAKGLASS_REASON_MAX} znaków)",
                                         f'<textarea id="reason" name="reason" required '
                                         f'minlength="{contract.BREAKGLASS_REASON_MIN}" '
                                         f'maxlength="{contract.BREAKGLASS_REASON_MAX}"></textarea>'),
                            "Otwórz dostęp serwisowy", busy="Otwieranie…") + "</div>")
        parts.append('<div class="section-title">Okna dostępu i podsumowania</div>')
        rows = []
        for s in summaries:
            ssh = s.get("ssh") if isinstance(s.get("ssh"), dict) else {}
            sudo = s.get("sudo") if isinstance(s.get("sudo"), dict) else {}
            audit = s.get("audit") if isinstance(s.get("audit"), dict) else {}
            rows.append((f"<a href=\"{BASE}/dostep/okno/{h(s.get('window_id'))}\">{self.t(s.get('started_at'))}</a>",
                         f"{self.t(s.get('closed_at'))} ({h(s.get('close_reason'))})", h(s.get("reason")),
                         str(len(ssh.get("logins") or [])), h(sudo.get("count", 0)),
                         "spójny" if audit.get("chain_ok") else '<span class="bad">USZKODZONY</span>'))
        parts.append(self.table(("Otwarte", "Zamknięte", "Powód", "Logowania SSH", "Polecenia sudo", "Dziennik"), rows,
                                empty="Brak zakończonych okien."))
        parts.append('<div class="section-title">Dziennik dostępu</div>'
                     + self.audit_table(history, ("window_id", "hours", "reason", "user")))
        return self.page("Dostęp serwisowy", "".join(parts), active="dostep",
                         intro="Czasowe okno, w którym dostawca może zalogować się na serwer, np. przy awarii.")

    def access_window(self, s: dict) -> str:
        ssh = s.get("ssh") if isinstance(s.get("ssh"), dict) else {}
        sudo = s.get("sudo") if isinstance(s.get("sudo"), dict) else {}
        admin = s.get("admin_http") if isinstance(s.get("admin_http"), dict) else {}
        audit = s.get("audit") if isinstance(s.get("audit"), dict) else {}
        actor = s.get("actor") if isinstance(s.get("actor"), dict) else {}
        extended = s.get("extended") if isinstance(s.get("extended"), dict) else None
        by = (extended.get("actor") if isinstance(extended.get("actor"), dict) else {}) if extended else {}
        parts = [f'<div class="card"><dl class="kv"><dt>Otworzył</dt><dd>{h(actor.get("id"))}</dd>'
                 f'<dt>Powód</dt><dd>{h(s.get("reason"))}</dd>'
                 f'<dt>Od – do</dt><dd>{self.t(s.get("started_at"))} – {self.t(s.get("closed_at"))} '
                 f'({h(s.get("close_reason"))})</dd>'
                 + (f'<dt>Przedłużenie</dt><dd>jednorazowo przez dostawcę ({h(by.get("id"))}) o '
                    f'{h(extended.get("hours"))} h, {self.t(extended.get("at"))}: {h(extended.get("reason"))}</dd>'
                    if extended else "")
                 + f'<dt>Dziennik audytu</dt><dd>wpisy {h(audit.get("from_seq"))}–{h(audit.get("to_seq"))}, '
                 f'{"łańcuch spójny" if audit.get("chain_ok") else "<span class=bad>ŁAŃCUCH USZKODZONY</span>"}, '
                 f'kotwica <code>{h(str(audit.get("head") or "")[:16])}</code></dd>'
                 f'<dt>Żądania do panelu</dt><dd>{h(admin.get("requests", 0))}</dd></dl></div>']
        logins = [x for x in ssh.get("logins") or [] if isinstance(x, dict)]
        parts.append(f'<div class="section-title">Logowania SSH ({len(logins)}, nieudane: {h(ssh.get("fails", 0))})</div>')
        parts.append(self.table(("Czas", "Konto", "Węzeł", "Klucz"), (
            (self.t(x.get("ts"), True), h(x.get("user")), h(x.get("node")), f"<code>{h(x.get('key_fp'))}</code>")
            for x in logins)))
        commands = [x for x in sudo.get("commands") or [] if isinstance(x, dict)]
        parts.append(f'<div class="section-title">Polecenia sudo ({h(sudo.get("count", len(commands)))}'
                     f'{", lista skrócona" if sudo.get("truncated") else ""})</div>')
        parts.append(self.table(("Czas", "Konto", "Polecenie"), (
            (self.t(x.get("ts"), True), h(x.get("user")), f"<code>{h(x.get('command'))}</code>") for x in commands)))
        runs = [x for x in s.get("ansible") or [] if isinstance(x, dict)]
        parts.append('<div class="section-title">Uruchomienia Ansible</div>' + self.table(
            ("Czas", "Zdarzenie", "Commit", "Plan", "Wynik"),
            ((self.t(x.get("ts"), True), h(x.get("event")), f"<code>{h(str(x.get('commit') or '')[:12])}</code>",
              f"<code>{h(str(x.get('plan_sha256') or '')[:16])}</code>", h(x.get("result"))) for x in runs)))
        return self.page(f"Okno dostępu {s.get('window_id', '')}", "".join(parts), active="dostep",
                         actions=f'<a class="btn secondary" href="{BASE}/dostep">Wróć</a>')

    # --- features ---------------------------------------------------------------------------------------------
    def feature_rows(self, doc: dict, back: str | None = None) -> str:
        flags = doc.get("features") or {}
        rows = []
        for name in contract.FEATURE_NAMES:
            label, description = FEATURE_INFO[name]
            enabled = bool(flags.get(name))
            inner = (f'<input type="hidden" name="feature" value="{h(name)}">'
                     f'<input type="hidden" name="enabled" value="{"false" if enabled else "true"}">')
            extra = ""
            if name == "ics":
                hosts = "\n".join(h(x) for x in doc.get("ics_hosts") or [] if isinstance(x, str))
                tid = self.uid("ics_hosts")
                textarea = self.field("Hosty kalendarzy (jeden w wierszu, bez https:// i portu)",
                                      f'<textarea id="{tid}" name="ics_hosts">{hosts}</textarea>')
                if enabled:
                    extra = self.form("funkcje", '<input type="hidden" name="feature" value="ics">'
                                                 '<input type="hidden" name="enabled" value="true">' + textarea,
                                      "Zapisz listę hostów", style="secondary", busy="Zapisywanie…", back=back)
                else:
                    inner += textarea
            elif name in contract.FEATURE_PROVIDERS:
                stored = doc.get(f"{name}_providers")
                chosen = [p for p in contract.FEATURE_PROVIDERS[name] if isinstance(stored, list) and p in stored]
                boxes = self.provider_boxes(name, chosen)
                if enabled:
                    active = ", ".join(PROVIDER_INFO[p][0] for p in chosen) or "brak (ruch zablokowany)"
                    extra = (f"<p>Dostawcy z Twoją zgodą: {h(active)}</p>"
                             + self.form("funkcje", f'<input type="hidden" name="feature" value="{h(name)}">'
                                                    '<input type="hidden" name="enabled" value="true">' + boxes,
                                         "Zapisz dostawców", style="secondary", busy="Zapisywanie…", back=back))
                else:
                    inner += boxes
            rows.append(f'<div class="toggle-row"><div class="t"><strong>{h(label)}</strong> '
                        + self.badge(("włączone" if enabled else "wyłączone")
                                     + (" domyślnie" if back and back.startswith("start/") else ""),
                                     "ok" if enabled else "muted")
                        + f"<p>{h(description)}</p>{extra}</div>"
                        + self.form("funkcje", inner, "Wyłącz" if enabled else "Włącz",
                                    style="danger" if enabled else "secondary",
                                    busy="Wyłączanie…" if enabled else "Włączanie…", back=back) + "</div>")
        return "".join(rows)

    @staticmethod
    def provider_boxes(feature: str, chosen: list[str]) -> str:
        """Checkboxes of a provider feature; web.act_feature reads <feature>_provider_<name>."""
        boxes = "".join(
            f'<label class="check"><input type="checkbox" name="{h(feature)}_provider_{h(p)}" value="1"'
            f'{" checked" if p in chosen else ""}> <span><strong>{h(PROVIDER_INFO[p][0])}</strong>: '
            f"{h(PROVIDER_INFO[p][1])}</span></label>"
            for p in contract.FEATURE_PROVIDERS[feature])
        return (f'<input type="hidden" name="{h(feature)}_providers" value="1">'
                f'<fieldset class="providers"><legend>Dostawcy (zgoda na ruch wychodzący do każdego z nich)</legend>'
                f"{boxes}</fieldset>")

    def features(self, doc: dict | None, egress: dict | None, widening: list[dict]) -> str:
        parts = []
        if egress:
            mode = {"observe": "obserwacja (ruch spoza listy jest logowany, nie blokowany)",
                    "enforce": "egzekwowanie (ruch spoza listy jest blokowany)"}.get(egress.get("mode"), egress.get("mode"))
            parts.append(f'<div class="card"><dl class="kv"><dt>Ruch wychodzący</dt><dd>{h(mode)}</dd>'
                         f'<dt>Odrzucone połączenia (5 min)</dt><dd>{h(egress.get("denied_5m", "—"))}</dd>'
                         f'<dt>Ostatnie zastosowanie reguł</dt><dd>{self.t(egress.get("last_apply_at"))}</dd></dl></div>')
        if widening:
            parts.append(f'<div class="flash info">{icon("info")}<div>Oczekujące wydania poszerzają listę dozwolonych '
                         'połączeń: ' + ", ".join(h(w.get("version")) for w in widening)
                         + f'. Zgodę wyrażasz na stronie <a href="{BASE}/aktualizacje">Aktualizacje</a>.</div></div>')
        if doc is None:
            parts.append('<div class="card"><p class="bad">Brak pliku funkcji na serwerze.</p></div>')
        else:
            parts.append('<div class="card">' + self.feature_rows(doc) + "</div>")
        return self.page("Funkcje i ruch wychodzący", "".join(parts), active="funkcje",
                         intro="Każda funkcja korzystająca z usług zewnętrznych otwiera nowe połączenia wychodzące. "
                               "Włączenie funkcji tutaj jest zgodą biura na ten ruch.")

    # --- recovery pack (guided, one-time) ---------------------------------------------------------------------------
    def recovery_steps(self, current: int) -> str:
        return self.stepper(((label, None) for label in RECOVERY_STEPS), current)

    def recovery_warning(self) -> str:
        return ('<ul class="consequences">'
                '<li><strong>Proces jest jednorazowy.</strong> Po potwierdzeniu zapisu pakietu nie da się go uruchomić '
                'ponownie z panelu.</li>'
                '<li>Pakiet i hasło przechowuj w <strong>absolutnie bezpiecznym miejscu</strong> — osobno: pliki na dwóch '
                'nośnikach offline (np. pendrive w sejfie), hasło na papierze u innej zaufanej osoby.</li>'
                '<li><strong>Wyciek pakietu razem z hasłem to bezpośrednie zagrożenie dla danych osobowych</strong> '
                'wyborców i biura: zawiera klucze danych i konto awaryjne panelu.</li>'
                '<li>Utratę lub podejrzenie wycieku pakietu <strong>zgłoś dostawcy oprogramowania natychmiast</strong>.</li>'
                '</ul>')

    def recovery(self, state: dict | None, back: str | None = None, onboarding: bool = False) -> str:
        state = state if isinstance(state, dict) else {}
        if state.get("state") == "confirmed":
            body = (self.recovery_steps(4) + '<div class="card"><div class="card-head"><h2>Pakiet zapisany</h2>'
                    f'{self.badge("zapisany", "ok")}</div>'
                    f'<p>Pakiet odzyskiwania wygenerował {h(state.get("generated_by"))} '
                    f'({self.t(state.get("generated_at"))}), a zapis potwierdził {h(state.get("confirmed_by"))} '
                    f'({self.t(state.get("confirmed_at"))}).</p>'
                    '<p><strong>Ponowne uruchomienie procesu nie jest możliwe.</strong> Pliki i hasło usunięto z serwera — '
                    'istnieją tylko u Ciebie.</p>'
                    f'<div class="flash warn">{icon("alert")}<div>Jeśli pakiet lub hasło zaginęły albo mogły wyciec, '
                    'zgłoś to dostawcy oprogramowania <strong>natychmiast</strong>. Tylko dostawca może unieważnić stary '
                    'pakiet i odblokować przygotowanie nowego.</div></div>'
                    + (f'<div class="actions"><a class="btn" href="{BASE}/{h(back)}">Dalej</a></div>' if back else "")
                    + "</div>")
            return self.page("Pakiet odzyskiwania", body, active="start" if onboarding else "odzyskiwanie")
        body = (self.recovery_steps(0) + '<div class="card"><div class="card-head"><h2>Zanim zaczniesz</h2>'
                f'{self.badge("obowiązkowy", "bad")}</div>'
                '<p>Pakiet to hasło na kartce i plik na pendrivie. Dzięki niemu biuro odzyska dostęp, gdy wszyscy '
                'administratorzy zgubią telefony albo serwer ulegnie awarii. Zawiera zaszyfrowane poświadczenia awaryjne '
                '(konto awaryjne panelu, konto <code>recovery</code> konsoli VPS) i klucze danych.</p>'
                '<h3>Przygotuj</h3><ul class="checklist">'
                '<li><span class="mark">1</span><span>Kartkę i długopis (albo drukarkę).</span></li>'
                '<li><span class="mark">2</span><span>Pendrive, który schowasz w sejfie albo u notariusza.</span></li>'
                '<li><span class="mark">3</span><span>10 minut bez przerw.</span></li></ul>'
                '<h3>Zasady</h3>' + self.recovery_warning()
                + f'<form method="get" action="{BASE}/odzyskiwanie/kod">'
                + (f'<input type="hidden" name="back" value="{h(back)}">' if back else "")
                + '<label class="check"><input type="checkbox" name="rozumiem" value="1" required> Rozumiem: proces jest '
                  'jednorazowy, a pakiet przechowam bezpiecznie i osobno od hasła.</label>'
                  '<div class="actions"><button type="submit">Dalej</button></div></form></div>')
        if state.get("state") == "generated":
            body = (f'<div class="flash warn">{icon("alert")}<div>Pakiet wygenerowano {self.t(state.get("generated_at"))}, '
                    'ale jego zapis nie został potwierdzony. Przygotuj nowy pakiet — poprzedni przestanie działać.</div>'
                    "</div>") + body
        return self.page("Pakiet odzyskiwania", body, active="start" if onboarding else "odzyskiwanie",
                         intro="Jednorazowy, prowadzony krok po kroku proces zapisania danych awaryjnych biura.")

    def recovery_code(self, back: str | None = None, onboarding: bool = False) -> str:
        body = (self.recovery_steps(1) + '<div class="card"><h2>Potwierdź kodem TOTP</h2>'
                '<p>Serwer przygotuje pakiet (kilkanaście sekund) i pokaże hasło. Przygotuj kartkę na hasło i nośnik na '
                'pliki. Pobieranie plików ruszy automatycznie.</p>'
                + self.form("odzyskiwanie", '<input type="hidden" name="rozumiem" value="1">', "Wygeneruj pakiet",
                            busy="Generowanie pakietu…", back=back,
                            note="Trwa szyfrowanie pakietu na serwerze. Nie zamykaj strony.")
                + f'<p class="hint"><a href="{BASE}/odzyskiwanie/pakiet' + (f"?back={h(back)}" if back else "")
                + '">Wróć</a></p></div>')
        return self.page("Pakiet odzyskiwania", body, active="start" if onboarding else "odzyskiwanie")

    def recovery_package(self, rid: str, d: dict, back: str | None = None, onboarding: bool = False) -> str:
        zip_url = f"{BASE}/zadania/{h(rid)}/plik/zip"
        files = []
        if d.get("file"):
            files.append(f'<li><a href="{BASE}/zadania/{h(rid)}/plik/file">{h(d.get("file"))}</a> — zaszyfrowany pakiet '
                         f'({h(d.get("bytes"))} B, SHA-256 <code>{h(d.get("sha256"))}</code>)</li>')
        if d.get("card"):
            files.append(f'<li><a href="{BASE}/zadania/{h(rid)}/plik/card">{h(d.get("card"))}</a> — karta do wydruku '
                         "(kody QR szyfrogramu, bez hasła)</li>")
        confirm = self.form(
            "odzyskiwanie/potwierdz",
            f'<input type="hidden" name="sha256" value="{h(d.get("sha256"))}">'
            f'<input type="hidden" name="rid" value="{h(rid)}">'
            '<label class="check"><input type="checkbox" name="zapisane" value="1" required> Tak — hasło zapisałem '
            "na papierze, a pliki na nośnikach offline. Przechowuję je osobno, w bezpiecznym miejscu.</label>",
            "Potwierdzam zapisanie pakietu", busy="Potwierdzanie…", back=back)
        body = (self.recovery_steps(2)
                + '<div class="card"><h2>1. Hasło pakietu (10 słów)</h2>'
                  '<p>Hasło jest zasłonięte. Odsłoń je, gdy nikt nie patrzy na ekran, i przepisz na papier. Po skopiowaniu '
                  'wyczyść schowek. Hasło nie jest częścią pobieranych plików.</p>'
                + self.secret_words(str(d.get("password") or ""), "Hasło pakietu odzyskiwania")
                + '<h2>2. Pliki</h2>'
                  '<p>Pobieranie archiwum ZIP z pakietem i kartą do wydruku rusza automatycznie. Jeśli się nie zaczęło, '
                  'pobierz je ręcznie.</p>'
                  f'<div class="actions"><a class="btn" href="{zip_url}" download data-autodownload="{h(rid)}">'
                  f'{icon("download")}Pobierz pakiet (ZIP)</a></div>'
                  f'<details><summary class="hint">Pojedyncze pliki</summary><ul>{"".join(files)}</ul></details>'
                  '<p class="hint">Pliki i hasło znikną z serwera po 10 minutach albo zaraz po potwierdzeniu.</p></div>'
                + '<div class="card danger-zone">'
                + "<h2>3. Czy na pewno dane są już bezpiecznie zapisane?</h2>"
                  "<p>Po potwierdzeniu serwer usunie pliki i hasło, a procesu nie da się powtórzyć z panelu. Sprawdź, "
                  "czy plik ZIP otwiera się na nośniku i czy hasło na kartce jest czytelne.</p>"
                + confirm + "</div>")
        return self.page("Pakiet odzyskiwania", body, active="start" if onboarding else "odzyskiwanie")

    # --- contacts ---------------------------------------------------------------------------------------------------
    def contacts_form(self, doc: dict | None, back: str | None = None) -> str:
        doc = doc or {}

        def person(key: str, title: str, required: bool) -> str:
            p = doc.get(key) if isinstance(doc.get(key), dict) else {}
            req = " required" if required else ""
            return (f"<h3>{h(title)}</h3>"
                    + self.field("Imię i nazwisko", f'<input id="{key}-name" name="{key}_name" type="text" '
                                                    f'maxlength="200" value="{h(p.get("name"))}"{req}>')
                    + self.field("E-mail", f'<input id="{key}-email" name="{key}_email" type="email" maxlength="200" '
                                           f'value="{h(p.get("email"))}">')
                    + self.field("Telefon", f'<input id="{key}-phone" name="{key}_phone" type="tel" maxlength="200" '
                                            f'value="{h(p.get("phone"))}">'))

        inner = (person("primary", "Osoba zgłaszająca naruszenie do UODO", True)
                 + person("secondary", "Zastępca (opcjonalnie)", False)
                 + person("iod", "Inspektor Ochrony Danych (jeśli wyznaczony)", False)
                 + self.field("Uwagi (opcjonalnie)", f'<input id="notes" name="notes" type="text" maxlength="200" '
                                                     f'value="{h(doc.get("notes"))}">'))
        updated = f'<p class="hint">Ostatnia zmiana: {self.t(doc.get("updated_at"))}.</p>' if doc.get("updated_at") else ""
        return updated + self.form("kontakty", inner, "Zapisz kontakty", busy="Zapisywanie…", back=back)

    # --- security: temporary lockdown and black box --------------------------------------------------------------------
    def security(self, doc: dict | None, contacts: dict | None = None, history: list[dict] | None = None) -> str:
        doc = doc if isinstance(doc, dict) else {}
        mode = doc.get("mode") or "normal"
        parts = []
        label, cls = LOCKDOWN_MODE.get(mode, (mode, "muted"))
        state = (f'<div class="card"><div class="card-head"><h2>Obecny tryb</h2>{self.badge(label, cls)}</div>'
                 + (f'<p>Od {self.t(doc.get("since"))}, włączył(a) {h((doc.get("actor") or {}).get("id"))}. '
                    f'Powód: {h(doc.get("reason"))}</p>' if mode != "normal" else
                    "<p>Serwer działa normalnie. Jeśli podejrzewasz atak, nieuprawniony dostęp albo działania wymierzone "
                    "w biuro — użyj jednego z trybów poniżej i zadzwoń do dostawcy.</p>")
                 + "</div>")
        parts.append(state)
        if mode == "lockdown":
            dr = self.uid("lr")
            parts.append('<div class="card"><h2>Zdejmij blokadę tymczasową</h2>'
                         '<p>CRM znów będzie dostępny dla personelu. Zrób to dopiero, gdy zagrożenie minęło.</p>'
                         + self.form("bezpieczenstwo/odblokuj", self.field(
                             "Uwagi (opcjonalnie)", f'<input id="{dr}" name="reason" type="text" maxlength="500">'),
                             "Zdejmij blokadę", busy="Zdejmowanie blokady…") + "</div>")
        elif mode == "normal":
            lr = self.uid("lr")
            parts.append(
                '<div class="card"><div class="card-head"><h2>Blokada tymczasowa</h2>'
                f'{self.badge("odwracalna", "warn")}</div>'
                '<p>Na wypadek podejrzenia działań wymierzonych w biuro. Możesz ją zdjąć w każdej chwili.</p>'
                '<ul class="consequences"><li>CRM przestaje działać dla <strong>wszystkich</strong> (personel i '
                'urządzenia biura).</li><li>Wszyscy zostają wylogowani z CRM.</li><li>Otwarty dostęp serwisowy '
                'zostaje zamknięty (możesz go świadomie otworzyć ponownie, by dostawca pomógł).</li>'
                '<li>Ten panel działa dalej z urządzeń biura. Baza danych nie jest szyfrowana ani zatrzymywana.</li>'
                '<li>Dostawca dostaje alarm z monitoringu.</li></ul>'
                + self.form("bezpieczenstwo/blokada", self.field(
                    f"Powód ({contract.LOCKDOWN_REASON_MIN}–{contract.LOCKDOWN_REASON_MAX} znaków, trafia do dziennika)",
                    f'<textarea id="{lr}" name="reason" required minlength="{contract.LOCKDOWN_REASON_MIN}" '
                    f'maxlength="{contract.LOCKDOWN_REASON_MAX}"></textarea>'),
                    "Włącz blokadę tymczasową", style="danger", busy="Włączanie blokady…") + "</div>")
        if mode in ("normal", "lockdown"):
            available = bool(doc.get("blackbox_available"))
            parts.append(
                '<div class="card danger-zone"><div class="card-head"><h2>Czarna skrzynka</h2>'
                f'{self.badge("nieodwracalna z panelu", "bad")}</div>'
                '<p>Na wypadek trwającego ataku albo nieuprawnionego dostępu do danych. Serwer natychmiast zatrzymuje '
                'usługi, odcina dostęp i szyfruje bazę danych kluczem, który ma wyłącznie dostawca (przechowywany offline).</p>'
                + (f'<div class="actions"><a class="btn danger" href="{BASE}/bezpieczenstwo/czarna-skrzynka">'
                   "Przejdź do włączenia czarnej skrzynki…</a></div>" if available else
                   f'<div class="flash warn">{icon("alert")}<div>Czarna skrzynka nie jest skonfigurowana na tym serwerze '
                   "(brak klucza dostawcy). Użyj blokady tymczasowej i zadzwoń do dostawcy.</div></div>")
                + "</div>")
        parts.append('<div class="section-title" id="kontakty">Kogo powiadomić</div>'
                     '<div class="card"><p>Naruszenie ochrony danych osobowych zgłasza do UODO biuro (RODO art. 33, '
                     'w ciągu 72 godzin). Dostawca zgłasza incydenty bezpieczeństwa produktu (CRA art. 14) i powiadomi '
                     'te osoby. Dane trafiają też do pakietu odzyskiwania; nie trafiają do monitoringu dostawcy.</p>'
                     + self.contacts_form(contacts, back="bezpieczenstwo") + "</div>")
        parts.append('<div class="section-title" id="dziennik">Dziennik zmian</div>'
                     '<p class="hint">Ostatnie działania w panelu i w sieci biura (kto, kiedy, co). Pełny dziennik ma '
                     "łańcuch skrótów, którego nie da się po cichu zmienić.</p>"
                     + self.audit_table(history or [], ("type", "status", "login", "role", "mode", "node_id", "name")))
        return self.page("Bezpieczeństwo", "".join(parts), active="bezpieczenstwo",
                         intro="Tryby awaryjne na wypadek ataku, kontakty do zgłaszania incydentów i dziennik zmian.")

    def blackbox_confirm(self, doc: dict | None, slug: str) -> str:
        doc = doc if isinstance(doc, dict) else {}
        if not doc.get("blackbox_available") or doc.get("mode") == "blackbox":
            return self.page("Czarna skrzynka", '<div class="card"><p>Czarna skrzynka jest niedostępna.</p></div>',
                             active="bezpieczenstwo")
        rid, sid = self.uid("bbr"), self.uid("bbs")
        body = (f'<div class="flash error" role="alert">{icon("alert")}<div><strong>Czy na pewno chcesz włączyć tryb '
                "czarnej skrzynki?</strong> Tej operacji nie da się cofnąć z panelu.</div></div>"
                '<div class="card danger-zone"><h2>Konsekwencje</h2><ul class="consequences">'
                "<li><strong>Nikt nie może się zalogować</strong> — ani do CRM, ani do tego panelu (także Ty).</li>"
                "<li>Wszystkie usługi zostają zatrzymane: CRM, formularz strony, publikacja, kopie zapasowe.</li>"
                "<li>Baza danych, pliki i lokalne kopie są szyfrowane kluczem dostawcy; niezaszyfrowane dane i klucze "
                "zostają usunięte z serwera.</li>"
                "<li>Odszyfrować i przywrócić pracę może <strong>tylko dostawca</strong> swoim kluczem przechowywanym offline — "
                "biuro nie ma tej możliwości. Dostawca dostaje alarm natychmiast.</li>"
                "<li>Kopie zapasowe Hetzner sprzed włączenia zostają bez zmian (decyzję o nich podejmuje właściciel "
                "projektu Hetzner po incydencie). Nowe kopie zawierają już tylko szyfrogram.</li>"
                "<li>Do czasu odblokowania biuro pracuje bez CRM. Pamiętaj o obowiązku zgłoszenia naruszenia do UODO "
                "(72 h), jeśli dane mogły wyciec.</li></ul></div>"
                '<div class="card"><h2>Potwierdzenie</h2>'
                + self.form("bezpieczenstwo/czarna-skrzynka",
                            self.field(f"Powód ({contract.LOCKDOWN_REASON_MIN}–{contract.LOCKDOWN_REASON_MAX} znaków)",
                                       f'<textarea id="{rid}" name="reason" required '
                                       f'minlength="{contract.LOCKDOWN_REASON_MIN}" '
                                       f'maxlength="{contract.LOCKDOWN_REASON_MAX}"></textarea>')
                            + self.field("Wpisz identyfikator biura, aby potwierdzić",
                                         f'<input id="{sid}" name="office" type="text" required autocomplete="off" '
                                         f'autocapitalize="none" spellcheck="false" maxlength="31">',
                                         f"Identyfikator biura: <code>{h(slug)}</code>"),
                            "Tak, włącz czarną skrzynkę", style="danger", busy="Włączanie czarnej skrzynki…",
                            note="Serwer odcina dostęp i zatrzymuje usługi. Po chwili zostaniesz wylogowany.")
                + f'<div class="actions"><a class="btn secondary" href="{BASE}/bezpieczenstwo">Nie, wróć</a></div></div>')
        return self.page("Czarna skrzynka", body, active="bezpieczenstwo")

    def blackbox_screen(self, doc: dict) -> str:
        bb = doc.get("blackbox") if isinstance(doc.get("blackbox"), dict) else {}
        state = {"sealing": "trwa szyfrowanie danych", "sealed": "dane zaszyfrowane", "failed": "szyfrowanie nieudane — "
                 "dostawca został powiadomiony"}.get(bb.get("state"), "aktywna")
        body = ('<div class="card"><p><strong>Serwer biura jest w trybie czarnej skrzynki.</strong> Dostęp jest odcięty, '
                'usługi zatrzymane, a dane zaszyfrowane kluczem dostawcy.</p>'
                f'<dl class="kv"><dt>Od</dt><dd>{self.t(doc.get("since"))}</dd><dt>Stan</dt><dd>{h(state)}</dd></dl>'
                '<p class="muted">Logowanie jest wyłączone. Przywrócenie pracy wymaga dostawcy oprogramowania i jego '
                'klucza przechowywanego offline. Skontaktuj się z dostawcą; jeśli dane osobowe mogły wyciec, pamiętaj o zgłoszeniu '
                "naruszenia do UODO w ciągu 72 godzin.</p></div>")
        return self.single("Czarna skrzynka", body, extra_class="blackbox")

    # --- export --------------------------------------------------------------------------------------------------------
    def backup_overview(self, statuses: dict[str, dict | None], recovery: dict | None, status: dict | None,
                        admin_export_url: str | None) -> str:
        """Kopia i odzyskiwanie: nightly backup, restore test, recovery pack, export in one place."""
        backup = statuses.get("backup") or {}
        pg = backup.get("pgdump") or {}
        restore = statuses.get("restore-test") or {}
        recovery = recovery if isinstance(recovery, dict) else {}
        confirmed = recovery.get("state") == "confirmed"
        pack = ('<div class="card"><div class="card-head"><h2>Pakiet odzyskiwania</h2>'
                + (self.badge("zapisany", "ok") if confirmed else self.badge("BRAK", "bad")) + "</div>"
                + (f'<p>Zapisany {self.t(recovery.get("confirmed_at"))} (potwierdził {h(recovery.get("confirmed_by"))}). '
                   "Pliki i hasło są tylko u biura.</p>" if confirmed else
                   "<p>Hasło na kartce i plik na pendrivie. Bez pakietu biuro nie odzyska dostępu po awarii albo "
                   "zgubieniu telefonów wszystkich administratorów.</p>")
                + f'<div class="actions"><a class="btn{" secondary" if confirmed else ""}" href="{BASE}/odzyskiwanie/pakiet">'
                + ("Szczegóły pakietu" if confirmed else "Zapisz pakiet teraz") + "</a></div></div>")
        nightly = ('<div class="grid-2"><div class="card"><div class="card-head"><h2>Kopia nocna</h2>'
                   + self.badge("OK" if backup.get("ok") else "UWAGA" if backup else "brak danych",
                                "ok" if backup.get("ok") else "bad" if backup else "muted") + "</div>"
                   f'<dl class="kv"><dt>Ostatnia udana</dt><dd>{self.t(pg.get("last_ok_at"))}</dd>'
                   f'<dt>Okno kopii Hetzner (UTC)</dt><dd>{h(backup.get("hetzner_window") or "—")}</dd></dl>'
                   '<p class="hint">Baza danych jest kopiowana co noc na serwerze, a cały serwer — przez Hetzner.</p></div>'
                   '<div class="card"><div class="card-head"><h2>Test odtworzenia</h2>'
                   + self.badge({"ok": "OK", "fail": "NIEUDANY"}.get(restore.get("state"), "brak"),
                                {"ok": "ok", "fail": "bad"}.get(restore.get("state"), "muted")) + "</div>"
                   f'<dl class="kv"><dt>Ostatni test</dt><dd>{self.t(restore.get("last_run_at"))}</dd></dl>'
                   '<p class="hint">Raz w miesiącu serwer odtwarza kopię na próbę i sprawdza, czy dane są całe.</p></div></div>')
        full_export = self.export_cards(status, admin_export_url)
        return self.page("Kopia i odzyskiwanie", pack + nightly + '<div class="section-title">Eksport danych</div>'
                         + full_export, active="odzyskiwanie",
                         intro="Kopia nocna, test odtworzenia, pakiet odzyskiwania i ręczny eksport danych biura.")

    def export_cards(self, status: dict | None, admin_export_url: str | None) -> str:
        running = isinstance(status, dict) and status.get("state") == "running"
        full = ('<div class="card"><div class="card-head"><h2>Pełny eksport serwera</h2>'
                f'{self.badge("kompletny", "info")}</div>'
                '<p>Cała baza danych (format <code>pg_dump</code>) i wszystkie pliki (załączniki, dokumenty, zdjęcia) w '
                'jednym archiwum zaszyfrowanym hasłem z 10 słów. To kopia do przechowania przez biuro i do odtworzenia '
                'serwera z pomocą dostawcy — nie do przeglądania w arkuszu.</p><ul>'
                '<li>Przygotowanie trwa od kilku do kilkudziesięciu minut, zależnie od ilości plików.</li>'
                '<li>Hasło zobaczysz raz; plik i hasło znikną z serwera 10 minut po przygotowaniu.</li>'
                '<li>Archiwum otwierasz programem <code>age</code> (instrukcja w pliku README w środku).</li></ul>')
        if running:
            full += (f'<div class="flash info">{icon("info")}<div>Trwa przygotowanie eksportu rozpoczętego '
                     f'{self.t(status.get("started_at"))}.</div></div>')
        else:
            full += self.form("eksport", "", "Pełny eksport serwera", busy="Uruchamianie eksportu…")
        full += "</div>"
        readable = ('<div class="card"><div class="card-head"><h2>Eksport czytelny (ZIP)</h2>'
                    f'{self.badge("JSONL + pliki", "muted")}</div>'
                    '<p>Tabele biura jako pliki JSON Lines i pliki ze spraw w archiwum ZIP AES-256 z hasłem, które '
                    'wybierasz sam. Otwiera się w 7-Zip, Keka lub WinZip. Wymaga zalogowania do CRM jako Poseł lub '
                    'Administrator z weryfikacją dwuetapową, na urządzeniu biura.</p>'
                    + (f'<div class="actions"><a class="btn secondary" href="{h(admin_export_url)}" target="_blank" '
                       f'rel="noopener noreferrer">{icon("external")}Otwórz eksport w CRM</a></div>'
                       if admin_export_url else "") + "</div>")
        return full + readable

    def export_progress(self, eid: str, result: dict | None) -> str:
        if not isinstance(result, dict) or result.get("state") == "running":
            body = ('<div class="card center"><span class="spinner lg" aria-hidden="true"></span>'
                    "<h2>Trwa przygotowanie eksportu</h2><p class=\"muted\">Baza danych i pliki są pakowane i szyfrowane. "
                    "Strona odświeża się sama — możesz ją zostawić otwartą.</p></div>")
            return self.page("Eksport danych", body, active="odzyskiwanie").replace(
                "<head>", f'<head><meta http-equiv="refresh" content="4;url={BASE}/eksport/{h(eid)}">', 1)
        if result.get("state") == "failed":
            body = (f'<div class="flash error">{icon("alert")}<div><strong>Eksport nie powiódł się.</strong> '
                    f'{h(result.get("message") or result.get("error"))}</div></div>'
                    f'<div class="actions"><a class="btn" href="{BASE}/odzyskiwanie">Wróć</a></div>')
            return self.page("Eksport danych", body, active="odzyskiwanie")
        body = ('<div class="card"><h2>1. Hasło archiwum</h2><p>Zapisz je w menedżerze haseł albo na papierze, osobno '
                "od pliku. Bez hasła archiwum jest bezużyteczne.</p>"
                + self.secret_words(str(result.get("password") or ""), "Hasło eksportu")
                + "<h2>2. Plik</h2>"
                f'<p>{h(result.get("file"))} — {h(result.get("bytes"))} B, SHA-256 <code>{h(result.get("sha256"))}</code></p>'
                f'<div class="actions"><a class="btn" href="{BASE}/eksport/{h(eid)}/plik" download>'
                f'{icon("download")}Pobierz archiwum</a></div>'
                f'<p class="hint">Plik i hasło znikną z serwera po 10 minutach od przygotowania '
                f'({self.t(result.get("finished_at"))}).</p></div>')
        return self.page("Eksport danych", body, active="odzyskiwanie")

    # --- first-run guide ---------------------------------------------------------------------------------------------
    def onboarding(self, step: str, *, contacts: dict | None, features: dict | None, update: dict | None,
                   users: dict[str, dict], crm: dict, registry: dict, recovery: dict | None) -> str:
        keys = [k for k, _ in ONBOARDING_STEPS]
        index = keys.index(step)
        steps = self.stepper(((label, f"{BASE}/start/{key}") for key, label in ONBOARDING_STEPS), index)
        nxt = keys[index + 1] if index + 1 < len(keys) else None
        prev = keys[index - 1] if index > 0 else None
        back = f"start/{step}"
        contacts_ok = isinstance(contacts, dict) and isinstance(contacts.get("primary"), dict)
        recovery_ok = isinstance(recovery, dict) and recovery.get("state") == "confirmed"
        admins = [u for u, d in users.items() if isinstance(d, dict) and d.get("enabled") and d.get("kind") != "emergency"]
        posels = [p for p in people.active(registry).values() if p.get("role") == "posel"]
        crm_known = crm.get("ok") is True or "posel_configured" in crm
        posel_ok = bool(posels) or crm.get("posel_configured") is True
        everyone = people.active(registry)

        def nav_buttons(next_label: str = "Dalej", enabled: bool = True) -> str:
            left = f'<a class="btn secondary" href="{BASE}/start/{prev}">Wstecz</a>' if prev else ""
            right = (f'<a class="btn" href="{BASE}/start/{nxt}">{h(next_label)}</a>' if nxt and enabled else
                     '<span class="hint">Uzupełnij ten krok, aby przejść dalej.</span>' if nxt else "")
            return f'<div class="actions">{left}{right}</div>'

        if step == "witaj":
            body = ('<div class="card"><h2>Witaj w panelu biura</h2>'
                    "<p>Ten panel służy do zarządzania biurem: osobami i ich urządzeniami, aktualizacjami, dostępem "
                    "serwisowym dostawcy i trybami awaryjnymi. Danych wyborców tu nie ma — są w CRM.</p>"
                    "<p>Pierwsza konfiguracja prowadzi Cię przez kilka kroków (ok. 20 minut):</p><ol>"
                    "<li>Kontakty do zgłaszania incydentów.</li><li>Konto Posła w CRM (robi się to raz).</li>"
                    "<li>Pakiet odzyskiwania — obowiązkowy: kartka i pendrive.</li>"
                    "<li>Przegląd ustawień domyślnych — co jest włączone i co możesz wyłączyć.</li>"
                    "<li>Zespół: drugi administrator i pracownicy.</li></ol>"
                    "<h3>Zasady bezpieczeństwa panelu</h3><ul><li>Każda zmiana wymaga nowego kodu z aplikacji "
                    "uwierzytelniającej.</li><li>Po 5 minutach bez aktywności nastąpi automatyczne wylogowanie.</li>"
                    "<li>Panel działa tylko na urządzeniach biura podłączonych do sieci biura.</li></ul>"
                    + nav_buttons("Zaczynamy") + "</div>")
        elif step == "kontakty":
            body = ('<div class="card"><h2>Kontakty do zgłaszania incydentów</h2>'
                    "<p>Kogo dostawca powiadamia o incydencie bezpieczeństwa i kto zgłasza naruszenie ochrony danych do "
                    "UODO (72 godziny). Ten krok jest wymagany.</p>"
                    + (f'<div class="flash ok">{icon("check")}<div>Kontakty są zapisane. Możesz je poprawić albo przejść '
                       "dalej.</div></div>" if contacts_ok else "")
                    + self.contacts_form(contacts, back=back) + nav_buttons(enabled=contacts_ok) + "</div>")
        elif step == "posel":
            if posels:
                inner = (f'<div class="flash ok">{icon("check")}<div>Konto Posła: <strong>{h(posels[0].get("full_name"))}'
                         f'</strong>. <a href="{BASE}/osoby/{h(posels[0]["login"])}">Szczegóły</a></div></div>')
            elif crm.get("posel_configured") is True:
                inner = (f'<div class="flash ok">{icon("check")}<div>CRM ma już konto Posła (założone wcześniej). '
                         f'Możesz je połączyć z osobą na liście <a href="{BASE}/osoby">Osoby</a>.</div></div>')
            else:
                inner = ("<p>Poseł dostaje konto w CRM z pełnymi uprawnieniami i urządzenie w sieci biura. Panel nie "
                         "ustala hasła: Poseł ustawi je sam przez jednorazowy link z karty, a potem włączy kod z "
                         "aplikacji (CRM tego wymaga). Ani panel, ani dostawca nie poznają hasła.</p>"
                         f'<div class="flash warn">{icon("info")}<div><strong>To robi się raz. Kolejnych Posłów nie '
                         "dodaje się w panelu.</strong> Sprawdź imię, nazwisko i adres e-mail przed utworzeniem.</div></div>"
                         + ("" if crm_known else
                            f'<div class="flash warn">{icon("alert")}<div>Nie udało się sprawdzić kont CRM (CRM '
                            "niedostępny?). Możesz spróbować — serwer sam odmówi, jeśli konto Posła już istnieje."
                            "</div></div>")
                         + f'<div class="actions"><a class="btn" href="{BASE}/osoby/dodaj?rola=posel&amp;back={h(back)}">'
                           f'{icon("user-plus")}Dodaj Posła</a></div>')
            body = ('<div class="card"><h2>Konto Posła</h2>' + inner
                    + nav_buttons(enabled=posel_ok or not crm_known) + "</div>")
        elif step == "odzyskiwanie":
            body = ('<div class="card"><div class="card-head"><h2>Pakiet odzyskiwania</h2>'
                    f'{self.badge("obowiązkowy", "bad")}</div>'
                    + (f'<div class="flash ok">{icon("check")}<div>Pakiet jest zapisany i potwierdzony.</div></div>'
                       if recovery_ok else
                       "<p>Pakiet to hasło na kartce i plik na pendrivie. Dzięki niemu biuro odzyska dostęp, gdy "
                       "wszyscy administratorzy zgubią telefony albo serwer ulegnie awarii. <strong>Bez pakietu nie "
                       "przejdziesz dalej.</strong></p>"
                       '<h3>Przygotuj</h3><ul class="checklist">'
                       '<li><span class="mark">1</span><span>Kartkę i długopis (albo drukarkę).</span></li>'
                       '<li><span class="mark">2</span><span>Pendrive, który schowasz w sejfie albo u notariusza.'
                       "</span></li>"
                       '<li><span class="mark">3</span><span>10 minut bez przerw.</span></li></ul>'
                       f'<div class="actions"><a class="btn" href="{BASE}/odzyskiwanie/pakiet?back={h(back)}">'
                       "Przygotuj pakiet</a></div>")
                    + nav_buttons(enabled=recovery_ok) + "</div>")
        elif step == "ustawienia":
            auto = (update or {}).get("auto_security") or {}
            auto_on = auto.get("policy") is not False and not auto.get("admin_optout")
            body = ('<div class="card"><h2>Ustawienia domyślne</h2>'
                    "<p>Tak serwer jest skonfigurowany po instalacji. Ustawienia oznaczone jako włączone działają "
                    "domyślnie — każde możesz tu wyłączyć (i później zmienić w menu).</p>"
                    '<h3>Zawsze włączone (ochrona)</h3><ul class="checklist">'
                    '<li><span class="mark ok">✓</span><span><strong>Szyfrowany tunel (tailnet)</strong> — CRM i panel '
                    "działają tylko na zarejestrowanych urządzeniach.</span></li>"
                    '<li><span class="mark ok">✓</span><span><strong>Dziennik audytu</strong> — każda zmiana i każde '
                    "logowanie dostawcy są zapisywane w łańcuchu, którego nie da się po cichu zmienić.</span></li>"
                    '<li><span class="mark ok">✓</span><span><strong>Kopia bazy co noc</strong> i test odtworzenia.</span></li>'
                    '<li><span class="mark ok">✓</span><span><strong>Dostęp serwisowy zamknięty</strong> — dostawca wchodzi '
                    "tylko w oknie otwartym przez biuro.</span></li>"
                    '<li><span class="mark ok">✓</span><span><strong>Automatyczne wylogowanie</strong> po 5 minutach '
                    "bezczynności.</span></li></ul>"
                    "<h3>Automatyczne poprawki bezpieczeństwa</h3>"
                    f'<div class="toggle-row"><div class="t"><strong>Instalacja poprawek w nocnym oknie</strong> '
                    f'{self.badge("włączone domyślnie", "ok") if auto_on else self.badge("wyłączone", "muted")}'
                    "<p>Zalecane. Wyłączenie widzi dostawca w monitoringu.</p></div>"
                    + (self.form("aktualizacje/autosecurity", '<input type="hidden" name="enabled" value="false">',
                                 "Wyłącz", style="danger", busy="Wyłączanie…", back=back) if auto_on else
                       self.form("aktualizacje/autosecurity", '<input type="hidden" name="enabled" value="true">',
                                 "Włącz", style="secondary", busy="Włączanie…", back=back)
                       if auto.get("policy") is not False else "")
                    + "</div><h3>Funkcje korzystające z usług zewnętrznych</h3>"
                    "<p class=\"hint\">Włączone funkcje otwierają połączenia wychodzące do dostawców usług.</p>"
                    + (self.feature_rows(features, back=back) if isinstance(features, dict) else
                       '<p class="bad">Brak pliku funkcji na serwerze.</p>')
                    + nav_buttons() + "</div>")
        elif step == "zespol":
            body = ('<div class="card"><h2>Zespół</h2>'
                    "<p>Dodaj osoby, które będą pracować w CRM. Każda dostanie kartę z kodami do przekazania. "
                    "Zalecamy <strong>dwóch administratorów</strong>: gdy jeden zgubi telefon, drugi przywróci mu dostęp. "
                    f"Teraz administratorów: <strong>{len(admins)}</strong>, osób na liście: "
                    f"<strong>{len(everyone)}</strong>.</p>"
                    f'<div class="actions"><a class="btn" href="{BASE}/osoby/dodaj?rola=administrator&amp;back={h(back)}">'
                    f'{icon("user-plus")}Dodaj drugiego administratora</a>'
                    f'<a class="btn secondary" href="{BASE}/osoby/dodaj?back={h(back)}">Dodaj pracownika</a></div>'
                    + (self.people_mini(everyone) if everyone else "")
                    + nav_buttons("Dalej" if len(admins) >= 2 else "Dalej (dodam później)") + "</div>")
        else:
            checks = [
                (contacts_ok, "Kontakty incydentów", "zapisane" if contacts_ok else "brak — wymagane", "kontakty"),
                (posel_ok, "Konto Posła", "jest" if posel_ok else "brak — wymagane" if crm_known else
                 "nie udało się sprawdzić CRM", "posel"),
                (recovery_ok, "Pakiet odzyskiwania", "zapisany" if recovery_ok else "niezapisany — wymagany",
                 "odzyskiwanie"),
                (len(admins) >= 2, "Administratorzy", f"{len(admins)} aktywne konto/a"
                 + ("" if len(admins) >= 2 else " — zalecane co najmniej 2"), "zespol"),
            ]
            items = "".join(
                f'<li><span class="mark {"ok" if ok else "warn"}">{"✓" if ok else "!"}</span><span><strong>{h(title)}'
                f'</strong> — {h(text)} <a href="{BASE}/start/{key}">zmień</a></span></li>'
                for ok, title, text, key in checks)
            ready = contacts_ok and recovery_ok and (posel_ok or not crm_known)
            finish = (self.form("start/zakoncz", "", "Zakończ konfigurację", busy="Zapisywanie…") if ready else
                      f'<div class="flash warn">{icon("alert")}<div>Najpierw uzupełnij kroki oznaczone jako wymagane.'
                      "</div></div>")
            body = ('<div class="card"><h2>Gotowe?</h2><ul class="checklist">' + items + "</ul>"
                    "<p>Po zakończeniu zobaczysz zwykły panel. Wszystko możesz zmienić później w menu.</p>"
                    + finish + nav_buttons() + "</div>")
        return self.page("Pierwsza konfiguracja", steps + body, active="start")

    # --- request results -----------------------------------------------------------------------------------------------
    def pending_result(self, rid: str, rtype: str) -> str:
        body = ('<div class="card center"><span class="spinner lg" aria-hidden="true"></span>'
                f'<h2>Wykonywanie: {h(REQUEST_LABELS.get(rtype, rtype))}</h2>'
                '<p class="muted">Serwer wykonuje żądanie. Strona odświeży się sama.</p>'
                f'<p class="hint">Identyfikator: <code>{h(rid)}</code></p></div>')
        return self.page("Żądanie w toku", body).replace(
            "<head>", f'<head><meta http-equiv="refresh" content="2;url={BASE}/zadania/{h(rid)}">', 1)

    def expired_result(self, rid: str) -> str:
        return self.page("Wynik niedostępny", '<div class="card"><p>Wynik tego żądania wygasł albo nie istnieje. '
                                              'Dane wrażliwe (klucze, kody, hasła) są usuwane po 10 minutach.</p>'
                                              f'<p class="hint"><code>{h(rid)}</code></p></div>')

    def result(self, res: dict, extra: dict | None = None, back: str | None = "") -> str:
        status = res.get("status")
        cls = {"ok": "ok", "rejected": "error", "error": "error"}.get(status, "info")
        label = {"ok": "Wykonano", "rejected": "Odrzucono", "error": "Błąd"}.get(status, status)
        rtype = res.get("type") or ""
        ico = {"ok": "check"}.get(status, "alert")
        parts = [f'<div class="flash {cls}">{icon(ico)}<div><strong>{h(label)}:</strong> {h(res.get("message"))}</div></div>']
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        if status == "ok":
            if rtype in ("console.user.reset_totp", "console.setup"):
                parts.append(self.totp_result(data))
            elif rtype in ("person.crm_create", "person.crm_link", "person.crm_reset_mfa"):
                parts.append(self.crm_link_card(data))
            elif rtype == "person.device.key":
                parts.append(self.device_key_card(data))
            elif rtype == "person.role.set" and isinstance(data.get("panel"), dict):
                parts.append(self.panel_card(data["panel"], data.get("panel_url")))
        if rtype in ("person.revoke", "person.resume") and isinstance(data.get("steps"), list):
            parts.append(self.revoke_steps(res, data))
        if extra and extra.get("temporary_password"):
            parts.append(f'<div class="card"><h2>Nowe hasło startowe</h2><p class="secret">{h(extra["temporary_password"])}'
                         "</p><p>Przekaż je osobiście (nie e-mailem ani komunikatorem). Przy pierwszym logowaniu "
                         "trzeba je zmienić. Hasło zniknie po opuszczeniu tej strony.</p></div>")
        meta = (f'<p class="hint">Żądanie <code>{h(res.get("id"))}</code>, {self.t(res.get("ts"), True)}'
                f'{", wpis audytu #" + h(res.get("audit_seq")) if res.get("audit_seq") is not None else ""}.</p>')
        link = (f'<div class="actions"><a class="btn" href="{BASE}/{h(back)}">'
                f'{"Przejdź do logowania" if back == "logowanie" else "Wróć"}</a></div>' if back is not None else "")
        title = REQUEST_LABELS.get(rtype, "Wynik żądania")
        if not self.user:
            return self.single(title, "".join(parts) + link + meta, wide=True)
        return self.page(title, "".join(parts) + link + meta)

    def totp_result(self, d: dict) -> str:
        uri = d.get("otpauth_uri") if isinstance(d.get("otpauth_uri"), str) else ""
        secret = d.get("totp_secret") if isinstance(d.get("totp_secret"), str) else ""
        grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
        parts = ['<div class="card"><h2>Aplikacja uwierzytelniająca</h2>'
                 '<p>Zeskanuj kod w aplikacji (np. Aegis, FreeOTP, Google Authenticator, 1Password).</p>',
                 self.qr_block(uri, f"TOTP: {d.get('login', '')}"),
                 f'<p>Albo wpisz klucz ręcznie:</p><p class="secret">{h(grouped)}</p>']
        if d.get("initial_password"):
            parts.append(f'<h2>Hasło startowe</h2><p class="secret">{h(d["initial_password"])}</p>'
                         '<p>Przy pierwszym logowaniu trzeba ustawić własne hasło.</p>')
        parts.append("<p class=\"hint\">Te dane znikną z serwera po 10 minutach i nie da się ich odtworzyć.</p></div>")
        return "".join(parts)

    def error(self, title: str, message: str) -> str:
        body = f'<div class="flash error">{icon("alert")}<div>{h(message)}</div></div>'
        if not self.user:
            return self.single(title, body + f'<p><a href="{BASE}/">Wróć do panelu</a></p>')
        return self.page(title, body)
