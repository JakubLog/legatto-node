"""Views of „Osoby”: people list, devices, the „Dodaj osobę” wizard, the handover card, person details,
device approval (iPhone, computer) and taking access away. Mixed into pages.View."""

from __future__ import annotations

from typing import Any

from . import contract, people, qr, validate
from .htmlkit import BASE, h, icon

WIZARD_STEPS = ("Kto to jest", "Rola", "Urządzenie", "Sprawdź i utwórz", "Karta")
ROLE_TEXT = {
    "posel": "Poseł: CRM z pełnymi uprawnieniami.",
    "administrator": "Administrator biura: CRM z pełnymi uprawnieniami i ten panel.",
    "pracownik": "Pracownik: pracuje w CRM (sprawy, wyborcy, kalendarz, korespondencja). Nie widzi panelu biura.",
    "asystent": "Asystent: tylko przegląda dane w CRM. Nie widzi panelu biura.",
}
DEVICE_SHORT = {"android": "telefon z Androidem", "iphone": "iPhone", "computer": "komputer"}
STEP_NAMES = {"devices": "Urządzenia", "crm": "Konto w CRM", "panel": "Konto w panelu biura"}


class PeopleViews:
    """Methods of pages.View for the people pages (self is a View)."""

    # --- small pieces ---------------------------------------------------------------------------------
    def tabs(self, active: str, counts: dict) -> str:
        items = (("osoby", "Osoby", counts.get("people", 0)),
                 ("osoby/urzadzenia", "Wszystkie urządzenia", counts.get("all_devices", 0)),
                 ("osoby/byle", "Byłe osoby", counts.get("former", 0)))
        return '<nav class="tabs" aria-label="Widok">' + "".join(
            f'<a class="{"on" if slug == active else ""}" href="{BASE}/{slug}"'
            f'{" aria-current=page" if slug == active else ""}>{h(label)} {self.badge(str(n), "muted")}</a>'
            for slug, label, n in items) + "</nav>"

    @staticmethod
    def role_html(role: str | None) -> str:
        label = h(people.ROLE_LABELS.get(role or "", role or "—"))
        return label + (' <span class="hint">(tylko podgląd)</span>' if role == "asystent" else "")

    def person_cell(self, person: dict, me: bool = False) -> str:
        name = person.get("full_name") or person.get("login")
        return (f'<div class="person"><span class="avatar">{h(people.initials(name))}</span><span>'
                f'<b>{h(name)}{" (Ty)" if me else ""}</b><small>{h(person.get("login"))}</small></span></div>')

    def device_chips(self, row: dict) -> str:
        chips = []
        for node in row["nodes"]:
            dot = '<span class="on"></span>' if node.get("online") else '<span class="off"></span>'
            chips.append(f'<span class="dev">{dot}{h(self.node_label(node, row["person"]))}</span>')
        for waiting in row["person"].get("waiting") or []:
            chips.append(f'<span class="dev wait">{h(people.DEVICE_LABELS.get(waiting.get("kind"), "Urządzenie"))} '
                         "czeka</span>")
        for key in row["person"].get("keys") or []:
            chips.append(f'<span class="dev wait">{icon("key")}klucz do {self.t(key.get("expires_at"))}</span>')
        return '<div class="devs">' + "".join(chips) + "</div>" if chips else '<span class="hint">brak</span>'

    @staticmethod
    def node_label(node: dict, person: dict | None = None) -> str:
        record = (person or {}).get("devices", {}).get(str(node.get("id"))) or {}
        return record.get("label") or node.get("name") or f"urządzenie {node.get('id')}"

    def seen(self, node: dict) -> str:
        if node.get("online"):
            return self.badge("połączone teraz", "ok")
        return f'<span class="hint">ostatnio {self.t(node.get("last_seen"))}</span>' if node.get("last_seen") else \
            '<span class="hint">jeszcze nie połączone</span>'

    @staticmethod
    def access_of(node: dict) -> str:
        return "CRM i panel" if contract.TAG_OFFICE_DEVICE in (node.get("tags") or []) else "CRM"

    def qr_letter(self, data: str, letter: str, caption: str) -> str:
        try:
            svg = qr.svg(data, "M", title=f"Kod {letter}")
        except qr.DataTooLong:
            svg = f'<p class="bad">Dane zbyt długie na kod QR ({h(letter)}).</p>'
        return (f'<figure class="qr qr-letter"><div class="qrbox">{svg}<b aria-hidden="true">{h(letter)}</b></div>'
                f"<figcaption>{caption}</figcaption></figure>")

    def hidden(self, **fields: Any) -> str:
        return "".join(f'<input type="hidden" name="{h(k)}" value="{h(v)}">' for k, v in fields.items())

    # --- list, devices, former people -----------------------------------------------------------------
    def people_list(self, data: dict) -> str:
        rows, legacy = data["rows"], data["legacy"]
        unfinished = [r for r in rows if r["state"][1] in ("warn", "bad")]
        parts = [self.tabs("osoby", data["counts"])]
        if unfinished:
            names = "; ".join(f'{r["person"].get("full_name")}: {r["state"][0].lower()}' for r in unfinished[:4])
            parts.append(f'<div class="flash warn">{icon("alert")}<div><strong>Nie wszystko gotowe '
                         f'({len(unfinished)}).</strong> {h(names)}{"…" if len(unfinished) > 4 else ""}</div></div>')
        table = []
        for row in rows:
            person = row["person"]
            panel = self.badge("tak", "info") if person.get("panel") else "nie"
            table.append((self.person_cell(person, row["login"] == self.user), self.role_html(person.get("role")),
                          self.device_chips(row), panel, self.badge(*row["state"]),
                          f'<a class="btn secondary small" href="{BASE}/osoby/{h(row["login"])}">Otwórz</a>'))
        parts.append(self.table(("Osoba", "Rola", "Urządzenia", "Panel biura", "Stan", ""), table,
                                empty="Nie ma jeszcze nikogo na liście. Dodaj pierwszą osobę.", actions_last=True)
                     .replace('<td data-label="Osoba">', '<td class="cell-person" data-label="Osoba">'))
        if legacy:
            items = []
            for entry in legacy:
                what = []
                if entry.get("panel"):
                    what.append("konto w panelu")
                if entry.get("nodes"):
                    what.append(f"urządzenia: {len(entry['nodes'])}")
                if entry.get("crm"):
                    what.append(f'konto CRM ({people.ROLE_LABELS.get(entry["crm"].get("role"), "?")}, '
                                f'{entry["crm"].get("email")})')
                elif entry["kind"] == "login":
                    what.append("login w sieci biura")
                query = f'login={h(entry["login"])}' if entry["login"] else f'crm={h(entry["crm"]["id"])}'
                items.append((h(entry.get("full_name")), h(", ".join(what)),
                              f'<a class="btn secondary small" href="{BASE}/osoby/polacz?{query}">Połącz z osobą</a>'))
            parts.append('<div class="section-title">Do połączenia (sprzed wersji 0.3.0)</div>'
                         '<p class="hint">Te konta i loginy powstały wcześniej, poza listą osób. Połącz je z osobą, '
                         "żeby widzieć jej urządzenia i zarządzać dostępem w jednym miejscu.</p>"
                         + self.table(("Kto", "Co ma", ""), items, actions_last=True))
        if data["unowned"]:
            parts.append(f'<p class="hint">Urządzenia bez przypisanej osoby: {len(data["unowned"])}. '
                         f'Przypisz je w zakładce <a href="{BASE}/osoby/urzadzenia">Wszystkie urządzenia</a>.</p>')
        parts.append('<p class="hint">Na liście nie ma konta awaryjnego z pakietu odzyskiwania — to nie jest osoba. '
                     f'Znajdziesz je w <a href="{BASE}/odzyskiwanie">Kopia i odzyskiwanie</a>.</p>')
        return self.page("Osoby", "".join(parts), active="osoby",
                         intro="Kto ma dostęp do CRM i panelu biura, na jakich urządzeniach.",
                         actions=f'<a class="btn" href="{BASE}/osoby/dodaj">{icon("user-plus")}Dodaj osobę</a>')

    def people_devices(self, data: dict, nodes: list[dict], doc: dict, checked: str | None) -> str:
        owners = {r["login"]: r for r in data["rows"]}
        index = people.owner_index(doc)
        table, tech = [], []
        for node in nodes:
            if people.is_server(node):
                continue
            node_id = str(node.get("id"))
            if people.is_vendor(node):
                person, action = f'<span class="hint">dostawca ({h(node.get("user"))})</span>', ""
            else:
                owner = people.owner_of(node, doc, index)
                row = owners.get(owner or "")
                if row is not None:
                    person = f'<a href="{BASE}/osoby/{h(owner)}">{h(row["person"].get("full_name"))}</a>'
                else:
                    person = (f'<span class="warn">bez przypisanej osoby</span> '
                              f'<a href="{BASE}/osoby/urzadzenia/{h(node_id)}/przypisz">Przypisz</a>')
                action = (f'<a class="btn danger small" href="{BASE}/osoby/urzadzenia/{h(node_id)}/odlacz">'
                          "Odłącz</a>")
            record = owners.get(index.get(node_id, "")) or {}
            kind = ((record.get("person") or {}).get("devices") or {}).get(node_id, {}).get("kind")
            hint = {"android": "telefon", "iphone": "telefon", "computer": "komputer"}.get(kind or "", "")
            table.append((f"<strong>{h(node.get('name'))}</strong>" + (f' <span class="hint">{h(hint)}</span>' if hint
                                                                       else ""),
                          person, h(self.access_of(node)),
                          "teraz" if node.get("online") else self.t(node.get("last_seen")), action))
            tech.append((h(node.get("name")), h(node.get("user")), h(", ".join(node.get("tags") or [])),
                         f"<code>{h(node.get('ip4'))}</code><br><code>{h(node.get('ip6'))}</code>",
                         self.t(node.get("expiry"))))
        for row in data["rows"]:
            for waiting in row["person"].get("waiting") or []:
                table.append((f"<strong>{h(people.DEVICE_LABELS.get(waiting.get('kind'), 'Urządzenie'))}</strong>",
                              f'<a href="{BASE}/osoby/{h(row["login"])}">{h(row["person"].get("full_name"))}</a>',
                              "—", '<span class="warn">czeka na zatwierdzenie</span>',
                              f'<a class="btn small" href="{BASE}/osoby/{h(row["login"])}/zatwierdz?urzadzenie='
                              f'{h(waiting.get("kind"))}">Zatwierdź</a>'))
        body = (self.tabs("osoby/urzadzenia", data["counts"])
                + (f'<p class="hint">Stan z {self.t(checked)}.</p>' if checked else "")
                + self.table(("Urządzenie", "Osoba", "Dostęp", "Ostatnio w sieci", ""), table,
                             empty="Brak urządzeń w sieci biura.", actions_last=True)
                + '<p class="hint">Serwera biura nie ma na liście (nie da się go odłączyć).</p>'
                + '<details class="more"><summary>Szczegóły (adresy w sieci biura)</summary><div>'
                + self.table(("Nazwa w sieci", "Użytkownik", "Znacznik", "Adresy", "Klucz węzła wygasa"), tech)
                + "</div></details>")
        return self.page("Osoby", body, active="osoby", intro="Wszystkie urządzenia w sieci biura i ich właściciele.",
                         actions=f'<a class="btn" href="{BASE}/osoby/dodaj">{icon("user-plus")}Dodaj osobę</a>')

    def people_former(self, data: dict) -> str:
        table = []
        for row in data["former"]:
            person = row["person"]
            if person.get("unfinished"):
                action = (f'<a class="btn danger small" href="{BASE}/osoby/{h(row["login"])}/odbierz?tryb=all">'
                          "Dokończ odbieranie</a>")
            else:
                action = (f'<a class="btn secondary small" href="{BASE}/osoby/dodaj?ponownie={h(row["login"])}">'
                          "Dodaj ponownie</a>")
            table.append((self.person_cell(person), self.role_html(person.get("role")),
                          f'{self.t(person.get("removed_at"))}<br><span class="hint">{h(person.get("removed_by"))}</span>',
                          self.badge(*row["state"]), action))
        body = (self.tabs("osoby/byle", data["counts"])
                + self.table(("Osoba", "Rola", "Dostęp odebrany", "Stan", ""), table,
                             empty="Nikt jeszcze nie odszedł.", actions_last=True)
                + '<p class="hint">Dane w CRM (sprawy, notatki, historia) zostają z nazwiskiem osoby. Żeby osoba '
                  "wróciła, dodaj ją ponownie — dostanie nową kartę.</p>")
        return self.page("Osoby", body, active="osoby", intro="Osoby, którym odebrano dostęp.",
                         actions=f'<a class="btn" href="{BASE}/osoby/dodaj">{icon("user-plus")}Dodaj osobę</a>')

    def people_mini(self, everyone: dict) -> str:
        items = "".join(f'<li><span class="mark ok">✓</span><span><strong>{h(p.get("full_name"))}</strong> — '
                        f'{self.role_html(p.get("role"))}</span></li>' for p in everyone.values())
        return f'<h3>Na liście</h3><ul class="checklist">{items}</ul>'

    # --- wizard „Dodaj osobę” ------------------------------------------------------------------------
    def wizard(self, step: int, w: dict, info: dict) -> str:
        """Steps 1–4 (5 = the card, a request result). `w` holds the answers kept in the session."""
        stepper = self.stepper(((label, None) for label in WIZARD_STEPS), step - 1)
        back_link = f"{BASE}/{h(w.get('back') or 'osoby')}"
        posel = w.get("role") == "posel"

        def nav(prev: int | None, label: str = "Dalej") -> str:
            left = (f'<a class="btn secondary" href="{BASE}/osoby/dodaj?krok={prev}">Wstecz</a>' if prev else
                    f'<a class="btn secondary" href="{back_link}">Anuluj</a>')
            return f'<div class="actions">{left}<button type="submit">{h(label)}</button></div>'

        def form(inner: str, prev: int | None) -> str:
            return (f'<form method="post" action="{BASE}/osoby/dodaj">{self.csrf_field()}'
                    f'<input type="hidden" name="krok" value="{step}">{inner}{nav(prev)}</form>')

        name = w.get("full_name") or "ta osoba"
        if step == 1:
            fn, em, lg = self.uid("full_name"), self.uid("email"), self.uid("login")
            inner = (self.field("Imię i nazwisko", f'<input id="{fn}" name="full_name" type="text" required '
                                                   f'maxlength="200" autocomplete="off" value="{h(w.get("full_name"))}">')
                     + self.field("Adres e-mail", f'<input id="{em}" name="email" type="email" required maxlength="254" '
                                                  f'autocapitalize="none" spellcheck="false" autocomplete="off" '
                                                  f'value="{h(w.get("email"))}">',
                                  "Tym adresem osoba loguje się do CRM. Bez Twojej zgody nic na niego nie wysyłamy.")
                     + '<details class="more"><summary>Szczegóły: login</summary><div>'
                     + self.field("Login w panelu i w sieci biura",
                                  f'<input id="{lg}" name="login" type="text" maxlength="41" autocapitalize="none" '
                                  f'spellcheck="false" value="{h(w.get("login"))}" placeholder="np. anna.nowak">',
                                  "Tworzy się sam z imienia i nazwiska. Małe litery, bez polskich znaków. Nie da się go "
                                  "później zmienić.") + "</div></details>")
            body = '<div class="card"><h2>Kto to jest?</h2>' + form(inner, None) + "</div>"
        elif step == 2:
            if posel:
                pid = self.uid("panel")
                inner = (f'<div class="flash warn">{icon("info")}<div><strong>Konto Posła. To robi się raz. Kolejnych '
                         "Posłów nie dodaje się w panelu.</strong></div></div>"
                         f"<p>{h(ROLE_TEXT['posel'])} Poseł dostaje też urządzenie w sieci biura.</p>"
                         f'<label class="check" for="{pid}"><input type="checkbox" id="{pid}" name="panel" value="1"'
                         f'{" checked" if w.get("panel") else ""}> <span>Poseł sam będzie zarządzał tym panelem '
                         "(konto w panelu, urządzenie biura)</span></label>")
                body = '<div class="card"><h2>Rola: Poseł</h2>' + form(inner, 1) + "</div>"
            else:
                role = w.get("role") or "pracownik"
                admin_note = (f'<div class="flash info">{icon("info")}<div>Wybieraj administratora tylko spośród '
                              "zaufanych osób. Zalecamy <strong>dwóch</strong> administratorów: gdy jeden zgubi telefon, "
                              f"drugi przywróci mu dostęp. Teraz administratorów: {info.get('admins', 0)}.</div></div>")
                inner = ('<div class="choices">'
                         f'<label class="choice"><input type="radio" name="role" value="pracownik"'
                         f'{" checked" if role in ("pracownik", "asystent") else ""}><span class="ci">{icon("users")}</span>'
                         "<span><b>Pracownik</b><span class=\"d\">Pracuje w CRM: sprawy, wyborcy, kalendarz, "
                         "korespondencja. Nie widzi panelu biura.</span><span class=\"sub\">"
                         f'<span class="opt"><input type="radio" name="scope" value="edit" aria-label="Może dodawać i '
                         f'zmieniać dane"{"" if role == "asystent" else " checked"}> Może dodawać i zmieniać dane '
                         '<span class="hint">(zalecane)</span></span>'
                         f'<span class="opt"><input type="radio" name="scope" value="view" aria-label="Tylko przegląda '
                         f'dane"{" checked" if role == "asystent" else ""}> Tylko przegląda dane (asystent)</span>'
                         "</span></span></label>"
                         f'<label class="choice"><input type="radio" name="role" value="administrator"'
                         f'{" checked" if role == "administrator" else ""}><span class="ci">{icon("shield")}</span>'
                         "<span><b>Administrator biura</b><span class=\"d\">Wszystko, co pracownik, i do tego zarządza "
                         "biurem w tym panelu: dodaje osoby, odbiera dostęp, zatwierdza aktualizacje, włącza blokadę w "
                         "razie ataku.</span></span></label></div>" + admin_note
                         + '<details class="more"><summary>Szczegóły: co dokładnie dostaje każda rola</summary><div>'
                         '<table><thead><tr><th></th><th>Pracownik</th><th>Asystent</th><th>Administrator biura</th>'
                         "</tr></thead><tbody><tr><td>Rola w CRM</td><td>pracownik</td><td>asystent (odczyt)</td>"
                         "<td>administrator (jak Poseł)</td></tr><tr><td>Panel biura (ten)</td><td>nie</td><td>nie</td>"
                         "<td>tak, z kodem z aplikacji</td></tr><tr><td>CRM w trybie administracji</td><td>nie</td>"
                         "<td>nie</td><td>tak</td></tr><tr><td>Urządzenie w sieci biura</td><td>urządzenie pracownika"
                         "</td><td>urządzenie pracownika</td><td>urządzenie biura</td></tr></tbody></table>"
                         '<p class="hint">Roli „Poseł” nie ma w kreatorze: jest jedna i powstaje przy pierwszej '
                         "konfiguracji.</p></div></details>")
                body = '<div class="card"><h2>Co ta osoba będzie robić?</h2>' + form(inner, 1) + "</div>"
        elif step == 3:
            device = w.get("device") or "android"
            ttl = w.get("key_ttl") or contract.PREAUTH_TTL
            choices = (("android", "devices", "Telefon z Androidem",
                        "Samsung, Xiaomi, Pixel i inne. Osoba zeskanuje kody z karty — może to zrobić sama."),
                       ("iphone", "devices", "iPhone",
                        "Wymaga Twojego zatwierdzenia: osoba pokaże Ci kod ze swojego telefonu. Zarezerwuj 5 minut razem."),
                       ("computer", "laptop", "Komputer",
                        "Windows albo Mac. Osoba wpisze krótkie polecenie z karty i pokaże Ci kod — tak jak przy iPhonie."),
                       ("none", "clock", "Dodam później", "Utworzysz tylko konta. Bez urządzenia osoba nie otworzy CRM."))
            radios = "".join(
                f'<label class="choice"><input type="radio" name="device" value="{key}"{" checked" if key == device else ""}>'
                f'<span class="ci">{icon(ico)}</span><span><b>{h(label)}</b><span class="d">{h(text)}</span></span></label>'
                for key, ico, label, text in choices)
            dl = self.uid("label")
            ttl_choice = (
                '<fieldset class="providers"><legend>Klucz telefonu z Androidem (na karcie)</legend>'
                f'<label class="check"><input type="radio" name="key_ttl" value="{contract.PREAUTH_TTL}"'
                f'{" checked" if ttl == contract.PREAUTH_TTL else ""}> <span><strong>Osoba jest obok mnie</strong> — '
                "klucz ważny 30 minut</span></label>"
                f'<label class="check"><input type="radio" name="key_ttl" value="{contract.PREAUTH_TTL_CARD}"'
                f'{" checked" if ttl == contract.PREAUTH_TTL_CARD else ""}> <span><strong>Wydrukuję kartę i przekażę '
                "później</strong> — klucz ważny 24 godziny. Kartę trzymaj jak klucz do biura.</span></label></fieldset>")
            inner = (f'<p class="muted">Wybierz jedno urządzenie na start. Kolejne dodasz później na karcie osoby.</p>'
                     f'<div class="choices c2">{radios}</div>'
                     + self.field("Nazwa urządzenia (nieobowiązkowo)",
                                  f'<input id="{dl}" name="device_label" type="text" maxlength="40" '
                                  f'value="{h(w.get("device_label"))}" placeholder="np. telefon służbowy">')
                     + ttl_choice
                     + '<details class="more"><summary>Szczegóły: dlaczego iPhone i komputer są inne</summary><div>'
                       "<p>Aplikacja Tailscale na iPhonie nie przyjmuje jednorazowego klucza przy własnym serwerze biura. "
                       "Zamiast tego pokazuje kod rejestracji, który zatwierdzasz w panelu (pod spodem: "
                       "<code>headscale auth register --auth-id …</code>). Komputer używa tej samej drogi: zamiast "
                       "przepisywać długi klucz, osoba wpisuje krótkie polecenie i pokazuje kod.</p></div></details>")
            body = f'<div class="card"><h2>Na czym {h(name)} będzie pracować?</h2>' + form(inner, 2) + "</div>"
        else:
            role = w.get("role") or "pracownik"
            device = w.get("device") or "none"
            panel = bool(w.get("panel")) if role == "posel" else role == "administrator"
            ttl_text = "24 godziny" if w.get("key_ttl") == contract.PREAUTH_TTL_CARD else "30 minut"
            device_text = people.DEVICE_LABELS.get(device, "dodam później")
            checklist = []
            if device == "android":
                checklist.append(("Dostęp telefonu do sieci biura.", f"Jednorazowy kod, ważny {ttl_text}."
                                  + (" Dlatego kartę przekaż od razu." if ttl_text == "30 minut" else
                                     " Przekaż kartę osobiście i nie zostawiaj jej na biurku.")))
            elif device in ("iphone", "computer"):
                checklist.append(("Miejsce na urządzenie w sieci biura.", "Zatwierdzisz je kodem z urządzenia, gdy osoba "
                                  "będzie obok Ciebie (karta podpowie, co zrobić)."))
            checklist.append((f"Konto w CRM (rola: {people.ROLE_LABELS[role].lower()}).",
                              f"Hasło ustawi {name} sam(a), przez jednorazowy link ważny 24 godziny. Panel ani "
                              "dostawca nie poznają hasła."))
            if panel:
                checklist.append(("Konto w panelu biura.", "Hasło startowe (zmiana przy pierwszym logowaniu) i kod do "
                                  "aplikacji uwierzytelniającej — tylko na ekranie, nie na wydruku."))
            items = "".join(f'<li><span class="mark ok">{i + 1}</span><span><strong>{h(t)}</strong> {h(d)}</span></li>'
                            for i, (t, d) in enumerate(checklist))
            send = ""
            if info.get("resend"):
                sid = self.uid("send")
                send = (f'<label class="check" for="{sid}"><input type="checkbox" id="{sid}" name="send_email" value="1">'
                        f' <span>Wyślij link do CRM także e-mailem na {h(w.get("email"))}</span></label>')
            summary = (f'<dl class="kv"><dt>Osoba</dt><dd><strong>{h(w.get("full_name"))}</strong> · {h(w.get("email"))}'
                       f'</dd><dt>Login</dt><dd><code>{h(w.get("login"))}</code></dd>'
                       f'<dt>Rola</dt><dd>{self.role_html(role)}{" + panel biura" if role == "posel" and panel else ""}</dd>'
                       f'<dt>Urządzenie</dt><dd>{h(device_text)}'
                       f'{" — " + h(w.get("device_label")) if w.get("device_label") else ""}</dd></dl>')
            technical = ('<details class="more"><summary>Szczegóły techniczne</summary><div><ul>'
                         f'<li>Sieć biura: użytkownik Headscale <code>{h(w.get("login"))}</code>'
                         + (f", klucz pre-auth {h(w.get('key_ttl'))}" if device == "android" else "")
                         + (", urządzenie biura (CRM + admin.app)" if panel else ", urządzenie pracownika (CRM)")
                         + ".</li><li>CRM: konto bez wysyłki e-maila (chyba że zaznaczysz), link ustawienia hasła "
                           "24 h, wymagane 2FA.</li>"
                         + ("<li>Panel: konto z hasłem startowym (zmiana przy pierwszym logowaniu) i sekretem TOTP."
                            "</li>" if panel else "")
                         + "<li>Wszystko w jednym żądaniu, jeden kod TOTP, wpis w dzienniku audytu. Gdy jeden element "
                           "się nie uda, panel cofa pozostałe i pokazuje, co poszło źle.</li></ul></div></details>")
            final = self.form("osoby/dodaj/utworz", send, "Utwórz dostęp", busy="Tworzenie dostępu…",
                              note="Serwer zakłada konta i klucz. To trwa kilkanaście sekund.")
            final = final.replace('<div class="actions">',
                                  f'<div class="actions"><a class="btn secondary" href="{BASE}/osoby/dodaj?krok=3">'
                                  "Wstecz</a>", 1)
            body = ('<div class="card"><h2>Sprawdź i utwórz</h2>' + summary + f'<h3>Panel utworzy teraz:</h3>'
                    f'<ul class="checklist">{items}</ul>'
                    f'<div class="flash warn">{icon("alert")}<div>Na następnym ekranie zobaczysz kartę z kodami. '
                    "<strong>Pokażemy ją tylko raz.</strong> Miej pod ręką drukarkę albo osobę obok siebie.</div></div>"
                    + technical + final + "</div>")
        title = "Dodaj Posła" if posel else "Dodaj osobę"
        return self.page(title, stepper + body, active="start" if not self.onboarding_done else "osoby",
                         intro="Kilka pytań. Na końcu dostaniesz kartę do przekazania nowej osobie.")

    # --- the handover card -------------------------------------------------------------------------------
    def person_card(self, d: dict, done: str = "osoby") -> str:
        person = d.get("person") if isinstance(d.get("person"), dict) else {}
        name, login = person.get("full_name") or "", person.get("login") or ""
        device = d.get("device") or "none"
        key = d.get("key") if isinstance(d.get("key"), dict) else None
        crm = d.get("crm") if isinstance(d.get("crm"), dict) else {}
        panel = d.get("panel") if isinstance(d.get("panel"), dict) else None
        server = d.get("login_server") or (key or {}).get("login_server") or ""
        prepared = d.get("prepared_at")
        try:
            link_until = validate.format_utc(validate.parse_utc(prepared) + people.CRM_LINK_HOURS * 3600)
        except (TypeError, ValueError):
            link_until = None
        steps = []
        install = {"android": "Otwórz Sklep Play, wyszukaj „Tailscale”, stuknij „Zainstaluj”.",
                   "iphone": "Otwórz App Store, wyszukaj „Tailscale”, stuknij „Pobierz”.",
                   "computer": "Wejdź na tailscale.com/download i zainstaluj Tailscale dla Windows albo Mac."}
        if device in install:
            steps.append(("Zainstaluj aplikację Tailscale",
                          f"<p>{h(install[device])} <strong>Nie loguj się</strong> kontem Google, Apple ani Microsoft — "
                          "serwer biura podasz w kroku 2.</p>"))
            qr_server = self.qr_letter(server, "A", f"Adres serwera<br><code>{h(server)}</code>")
            if device == "android" and key:
                until = self.t(key.get("expires_at"))
                steps.append(("Połącz telefon z siecią biura",
                              "<ol><li>Otwórz Tailscale. Stuknij ⋮ (menu) → „Use an alternate server”.</li>"
                              "<li>Zeskanuj aparatem kod <strong>A</strong>, skopiuj adres i wklej go w Tailscale.</li>"
                              "<li>W tym samym menu stuknij „Use an auth key”. Zeskanuj kod <strong>B</strong>, skopiuj "
                              "i wklej.</li><li>Gotowe, gdy Tailscale pokazuje „Connected”. Zostaw aplikację włączoną."
                              "</li></ol>"
                              f'<div class="qr-row">{qr_server}'
                              + self.qr_letter(key.get("key") or "", "B",
                                               f'Klucz telefonu<br><span class="until">ważny do {until}</span>')
                              + "</div>"))
            elif device == "iphone":
                steps.append(("Połącz iPhone’a z siecią biura",
                              "<ol><li>Otwórz Tailscale. Wybierz logowanie na innym serwerze („Use a custom coordination "
                              "server”) i wpisz adres albo zeskanuj kod <strong>A</strong>.</li>"
                              "<li>Stuknij „Log in”. Tailscale pokaże stronę z kodem.</li>"
                              "<li>Pokaż ten ekran administratorowi — zatwierdzi Twój telefon.</li></ol>"
                              f'<div class="qr-row">{qr_server}</div>'
                              f'<p class="screen-only noprint"><a class="btn small" href="{BASE}/osoby/{h(login)}/'
                              'zatwierdz?urzadzenie=iphone">Zatwierdź iPhone’a teraz</a></p>'))
            else:
                steps.append(("Połącz komputer z siecią biura",
                              "<ol><li>Otwórz Terminal (Mac) albo PowerShell jako administrator (Windows).</li>"
                              "<li>Przepisz polecenie i naciśnij Enter:</li></ol>"
                              f'<p class="secret">tailscale up --login-server={h(server)}</p>'
                              "<ol start=\"3\"><li>Otworzy się strona z kodem. Pokaż ją administratorowi — zatwierdzi "
                              "komputer.</li></ol>"
                              f'<p class="screen-only noprint"><a class="btn small" href="{BASE}/osoby/{h(login)}/'
                              'zatwierdz?urzadzenie=computer">Zatwierdź komputer teraz</a></p>'))
        else:
            steps.append(("Urządzenie", "<p>Urządzenie dodamy później. Bez urządzenia w sieci biura CRM się nie otworzy "
                                        "— administrator przygotuje dla Ciebie osobny krok.</p>"))
        link = crm.get("link") or ""
        steps.append(("Ustaw hasło do CRM",
                      f"<ol><li>Zeskanuj kod <strong>C</strong>. Otworzy się strona CRM biura"
                      f"{' (działa tylko po kroku 2)' if device != 'none' else ''}.</li>"
                      "<li>Ustaw hasło: co najmniej 12 znaków, wielka i mała litera, cyfra, znak specjalny.</li>"
                      "<li>CRM pokaże kod do aplikacji uwierzytelniającej (np. Google Authenticator, Aegis). Zeskanuj go "
                      "tą aplikacją.</li></ol>"
                      f'<p>Twój login do CRM: <span class="val">{h(person.get("email"))}</span></p>'
                      + ("<p>Ten sam link wysłano też e-mailem.</p>" if crm.get("emailed") else "")
                      + '<div class="qr-row">' + self.qr_letter(link, "C", "Ustawienie hasła do CRM<br>"
                                                                  f'<span class="until">ważny do {self.t(link_until)}'
                                                                  "</span>") + "</div>"))
        if panel:
            panel_url = d.get("panel_url") or ""
            steps.append(("Zaloguj się do panelu biura " + self.badge("tylko administrator", "info"),
                          f"<ol><li>Zeskanuj kod <strong>D</strong> albo wpisz adres panelu w przeglądarce.</li>"
                          f'<li>Login: <span class="val">{h(panel.get("login"))}</span> · hasło startowe: '
                          '<span class="screen-only">' + f'<span class="val">{h(panel.get("initial_password"))}</span>'
                          '</span><span class="print-only-inline">pokazane przy administratorze</span></li>'
                          "<li>Panel poprosi o nowe hasło. Wymyśl inne niż do CRM.</li>"
                          "<li>Kod z aplikacji uwierzytelniającej: zeskanuj kod <strong>E</strong> w tej samej aplikacji "
                          "co w kroku 3.</li></ol>"
                          f'<div class="qr-row">' + self.qr_letter(panel_url, "D", f"Adres panelu<br><code>{h(panel_url)}</code>")
                          + '<div class="screen-only">' + self.qr_letter(panel.get("otpauth_uri") or "", "E",
                                                                          "Kod do aplikacji uwierzytelniającej")
                          + '<div class="screen-tag">nie drukuje się — zeskanuj teraz</div></div></div>'
                          '<p class="print-only"><strong>Hasło startowe i kod E przekazano przy administratorze.</strong> '
                          "Nie masz kodu E w aplikacji? Poproś administratora o nowy kod.</p>"))
        crm_url = d.get("crm_url") or ""
        steps.append(("Gotowe — zapamiętaj",
                      f"<ul><li>CRM biura: <strong>{h(crm_url)}</strong> — dodaj go do ekranu głównego telefonu.</li>"
                      "<li>CRM i panel działają tylko, gdy Tailscale jest włączony.</li>"
                      f"<li><strong>Zgubiony telefon? Zgłoś to od razu:</strong> {h(d.get('prepared_by'))}. Odłączymy go "
                      "w minutę.</li></ul>"))
        sections = "".join(f'<section class="hstep"><span class="num">{i + 1}</span><div><h3>{title}</h3>{inner}</div>'
                           f"</section>" for i, (title, inner) in enumerate(steps))
        when = (f"Krok 2 zrób do {self.t(key.get('expires_at'))}. " if device == "android" and key else "")
        sheet = (f'<article class="sheet" id="karta-sheet"><div class="sheet-head"><div>'
                 f'<p class="muted" style="margin:0">{h(self.title)}</p><h2>Twój dostęp do systemów biura</h2>'
                 f'<p><strong>{h(name)}</strong> · {h(people.ROLE_LABELS.get(person.get("role"), ""))}</p>'
                 f'<p class="muted">Przygotował(a): {h(d.get("prepared_by"))}, {self.t(prepared)}</p></div>'
                 '<div class="stamp">Poufne<br>jednorazowe</div></div>'
                 f'<div class="once">{icon("alert")}<div>Zrób kroki <strong>po kolei</strong>. Każdy kod działa tylko raz. '
                 f"{h(when)}Po wszystkim zniszcz kartę — najlepiej w niszczarce.</div></div>"
                 + sections
                 + f'<div class="sheet-foot"><span>Utworzona w panelu biura</span><span>Coś nie działa? '
                   f'{h(d.get("prepared_by"))}</span></div></article>')
        head = (f'<div class="noprint"><div class="flash error">{icon("alert")}<div><strong>Karta jest pokazana tylko '
                "raz.</strong> Po zamknięciu tej strony (albo po 10 minutach) kodów nie da się odtworzyć. Wtedy na "
                "karcie osoby wybierz „Nowy link do CRM” albo „Dodaj urządzenie”.</div></div></div>")
        foot = (f'<div class="card noprint" style="margin-top:1rem"><div class="actions" style="margin-top:0">'
                f'<a class="btn" href="{BASE}/{h(done)}">Przekazane — zamknij kartę</a>'
                f'<span class="hint">Gdy {h(name)} zrobi kroki, na liście Osoby zobaczysz „Działa”.</span></div></div>')
        return self.page(f"Karta: {name}", head + sheet + foot, active="osoby" if self.onboarding_done else "start",
                         intro="Przekaż ją osobiście. Nie wysyłaj e-mailem ani komunikatorem.",
                         actions=f'<button type="button" data-print>{icon("printer")}Drukuj kartę</button>')

    # --- person details ----------------------------------------------------------------------------------
    def person_details(self, row: dict, history: list[dict], resend: bool) -> str:
        person, login = row["person"], row["login"]
        me = login == self.user
        account, user = row["account"], row["user"]
        removed = person.get("state") == "removed"
        name = person.get("full_name") or login
        badges = (self.badge(people.ROLE_LABELS.get(person.get("role"), "?"), "info") + self.badge(*row["state"]))
        meta = " · ".join(h(x) for x in (login, person.get("email")) if x)
        meta += f" · dodana {self.t(person.get('created_at'))} przez {h(person.get('created_by'))}"
        actions = ""
        if not removed:
            actions = (f'<div class="row-actions"><a class="btn" href="{BASE}/osoby/{h(login)}/urzadzenie">'
                       f'{icon("devices")}Dodaj urządzenie</a><a class="btn secondary bad-text" '
                       f'href="{BASE}/osoby/{h(login)}/odbierz">Odbierz dostęp</a></div>')
        head = (f'<p class="hint" style="margin:0 0 .5rem"><a href="{BASE}/osoby">← Osoby</a></p>'
                f'<div class="person-head"><div class="who2"><span class="avatar lg">{h(people.initials(name))}</span>'
                f'<div><h1>{h(name)}{" (Ty)" if me else ""}</h1><div class="row-actions">{badges}</div>'
                f'<p class="hint" style="margin:.3rem 0 0">{meta}</p></div></div>{actions}</div>')
        parts = [head]
        if person.get("state") == "paused":
            parts.append(f'<div class="flash warn">{icon("clock")}<div><strong>Przerwa od '
                         f'{self.t(person.get("paused_at"))}.</strong> Logowanie do CRM i panelu jest zablokowane, '
                         "urządzenia zostały.</div></div>"
                         + '<div class="card">' + self.form("osoby/wznow", self.hidden(login=login),
                                                            "Zakończ przerwę", busy="Odblokowywanie…",
                                                            back=f"osoby/{login}") + "</div>")
        if removed:
            parts.append(f'<div class="flash info">{icon("info")}<div>Dostęp odebrany {self.t(person.get("removed_at"))} '
                         f'({h(person.get("removed_by"))}).'
                         + (" Nie wszystko się udało: " + h(", ".join(STEP_NAMES.get(x, x) for x in person["unfinished"]))
                            + f'. <a href="{BASE}/osoby/{h(login)}/odbierz?tryb=all">Dokończ</a>.'
                            if person.get("unfinished") else "") + "</div></div>")
            return self.page(name, "".join(parts), active="osoby", heading=False)
        # access
        if not person.get("crm_id"):
            crm_row = ("<strong>CRM biura</strong> " + self.badge("brak konta", "warn"),
                       "<p>Ta osoba nie ma jeszcze konta w CRM.</p>",
                       f'<a class="btn secondary small" href="{BASE}/osoby/{h(login)}/crm">Załóż konto w CRM</a>')
        else:
            expires = people.link_expires(person)
            if account is None:
                badge, text = self.badge("stan nieznany", "muted"), "CRM nie podał stanu konta (sprawdzamy co kilka minut)."
            elif account.get("is_active") is False:
                badge, text = self.badge("zablokowane", "bad"), "Logowanie do CRM jest zablokowane."
            elif not account.get("password_set"):
                badge = self.badge("czeka na hasło", "warn")
                text = ("Link do ustawienia hasła " + (f"ważny do {self.t(validate.format_utc(expires))}."
                                                       if expires else "nie jest znany panelowi."))
            else:
                badge, text = self.badge("aktywne", "ok"), "Hasło ustawione."
            crm_row = ("<strong>CRM biura</strong> " + badge,
                       f"<p>Rola: {self.role_html(person.get('role'))}. {h(text)}</p>",
                       (f'<a class="btn secondary small" href="{BASE}/osoby/{h(login)}/link">Nowy link do CRM</a>'
                        f'<a class="btn secondary small" href="{BASE}/osoby/{h(login)}/2fa">Zgubiony telefon: wyłącz 2FA w '
                        "CRM i daj nowy link</a>") if person.get("state") == "active" else "")
        rows = [crm_row]
        if person.get("panel"):
            if user is None:
                panel_badge, panel_text = self.badge("brak konta", "warn"), "Konto w panelu nie istnieje."
            elif not user.get("enabled"):
                panel_badge, panel_text = self.badge("zablokowane", "bad"), "Logowanie do panelu jest zablokowane."
            elif user.get("must_change"):
                panel_badge, panel_text = self.badge("czeka na pierwsze logowanie", "warn"), "Hasło startowe jeszcze nieużyte."
            else:
                panel_badge, panel_text = self.badge("aktywne", "ok"), "Własne hasło i kod z aplikacji."
            if me:
                panel_actions = f'<a class="btn secondary small" href="{BASE}/moje-konto">Moje konto (hasło, kod)</a>'
            elif user is not None:
                panel_actions = (f'<a class="btn secondary small" href="{BASE}/osoby/{h(login)}/haslo">Nowe hasło '
                                 f'startowe</a><a class="btn secondary small" href="{BASE}/osoby/{h(login)}/kod">Nowy kod '
                                 "do aplikacji</a>")
            else:
                panel_actions = ""
            rows.append(("<strong>Panel biura</strong> " + panel_badge, f"<p>{h(panel_text)}</p>", panel_actions))
        else:
            rows.append(("<strong>Panel biura</strong> " + self.badge("brak dostępu", "muted"),
                         "<p>Ta osoba nie widzi panelu biura.</p>", ""))
        role_action = ("" if me or person.get("role") == "posel" else
                       f'<a class="btn secondary small" href="{BASE}/osoby/{h(login)}/rola">Zmień rolę</a>')
        rows.append(("<strong>Rola</strong>", f"<p>{h(ROLE_TEXT.get(person.get('role') or '', ''))}"
                     + (" Rolę Posła zmienia tylko dostawca." if person.get("role") == "posel" else "")
                     + ("" if not me else " Własnej roli nie zmienisz.") + "</p>", role_action))
        access = "".join(f'<div class="access-row"><div class="t">{a}{b}</div><div class="row-actions">{c}</div></div>'
                         for a, b, c in rows)
        parts.append('<div class="card"><div class="card-head"><h2>Dostęp</h2></div>' + access
                     + '<details class="more"><summary>Szczegóły</summary><div><p>„Nowy link do CRM” unieważnia '
                       "poprzedni link. Działa też, gdy ktoś zapomniał hasła. Zgubiony telefon z aplikacją z kodem do CRM: "
                       "„Zgubiony telefon: wyłącz 2FA w CRM i daj nowy link” — osoba ustawi hasło i zeskanuje nowy kod."
                     + (" Biuro ma skonfigurowaną wysyłkę e-maili, więc link możesz też wysłać e-mailem." if resend else
                        " Bez skonfigurowanej wysyłki e-maili (Resend) link przekazujesz osobiście.")
                     + "</p><p>„Nowy kod do aplikacji” = nowy sekret TOTP panelu; stary przestaje działać od razu.</p>"
                       "</div></details></div>")
        # devices
        table = []
        for node in row["nodes"]:
            record = (person.get("devices") or {}).get(str(node.get("id"))) or {}
            kind = people.DEVICE_LABELS.get(record.get("kind") or "", "Urządzenie")
            table.append((f"<strong>{h(kind)}</strong><br><span class=\"hint\">{h(node.get('name'))}</span>",
                          self.seen(node), self.t(record.get("added_at")) if record.get("added_at") else "—",
                          f'<a class="btn danger small" href="{BASE}/osoby/urzadzenia/{h(node.get("id"))}/odlacz">'
                          "Odłącz</a>"))
        for waiting in person.get("waiting") or []:
            table.append((f"<strong>{h(people.DEVICE_LABELS.get(waiting.get('kind'), 'Urządzenie'))}</strong>"
                          + (f"<br><span class=\"hint\">{h(waiting.get('label'))}</span>" if waiting.get("label") else ""),
                          self.badge("czeka na zatwierdzenie", "warn"), self.t(waiting.get("since")),
                          f'<a class="btn small" href="{BASE}/osoby/{h(login)}/zatwierdz?urzadzenie='
                          f'{h(waiting.get("kind"))}">Zatwierdź</a>'))
        for key in person.get("keys") or []:
            table.append((f"<strong>{h(people.DEVICE_LABELS.get(key.get('kind'), 'Urządzenie'))}</strong>"
                          + (f"<br><span class=\"hint\">{h(key.get('label'))}</span>" if key.get("label") else ""),
                          self.badge(f"klucz ważny do {self.t(key.get('expires_at'))}", "warn"),
                          self.t(key.get("created_at")), ""))
        tech = "".join(f"<p>Nazwa w sieci: <code>{h(n.get('name'))}</code> · {h(n.get('ip4'))} · {h(n.get('ip6'))} · "
                       f"{'urządzenie biura (CRM + panel)' if contract.TAG_OFFICE_DEVICE in (n.get('tags') or []) else 'urządzenie pracownika (CRM)'}"
                       f" · klucz węzła wygasa: {self.t(n.get('expiry')) if n.get('expiry') else 'nigdy'}</p>"
                       for n in row["nodes"])
        parts.append('<div class="card"><div class="card-head"><h2>Urządzenia</h2>'
                     f'<a class="btn secondary small" href="{BASE}/osoby/{h(login)}/urzadzenie">Dodaj urządzenie</a></div>'
                     + self.table(("Urządzenie", "W sieci", "Dodane", ""), table, empty="Brak urządzeń.",
                                  actions_last=True).replace('class="table-wrap"',
                                                             'class="table-wrap" style="box-shadow:none;margin:0"', 1)
                     + (f'<details class="more"><summary>Szczegóły techniczne</summary><div>{tech}</div></details>'
                        if tech else "") + "</div>")
        # history
        items = "".join(f"<li><time>{self.t(e.get('ts'))}</time><span>{h(self.history_text(e))}</span></li>"
                        for e in history[:10])
        parts.append('<div class="card"><h2>Historia</h2>'
                     + (f'<ul class="timeline">{items}</ul>' if items else '<p class="muted">Brak wpisów.</p>')
                     + f'<p class="hint" style="margin-top:.5rem">Pełny dziennik: <a href="{BASE}/bezpieczenstwo#dziennik">'
                       "Bezpieczeństwo → Dziennik zmian</a>.</p></div>")
        return self.page(name, "".join(parts), active="osoby", heading=False)

    @staticmethod
    def history_text(entry: dict) -> str:
        params = entry.get("params") if isinstance(entry.get("params"), dict) else {}
        actor = (entry.get("actor") or {}).get("id") if isinstance(entry.get("actor"), dict) else None
        event = entry.get("event")
        texts = {
            "console.person.add": f"{actor} dodał(a) osobę ({people.ROLE_LABELS.get(params.get('role'), '')}, "
                                  f"{DEVICE_SHORT.get(params.get('device'), 'bez urządzenia')}).",
            "console.person.import": f"{actor} połączył(a) osobę z listą.",
            "console.person.role": f"{actor} zmienił(a) rolę na: {people.ROLE_LABELS.get(params.get('to'), '')}.",
            "console.person.resume": f"{actor} zakończył(a) przerwę.",
        }
        if event == "console.person.crm":
            return {"create": f"{actor} założył(a) konto w CRM.", "link": f"{actor} wydał(a) nowy link do CRM."}.get(
                params.get("action"), f"{actor}: konto w CRM.")
        if event == "console.person.device":
            return {"key": f"{actor} wydał(a) klucz urządzenia.", "approve": f"{actor} zatwierdził(a) urządzenie.",
                    "assign": f"{actor} przypisał(a) urządzenie."}.get(params.get("action"), f"{actor}: urządzenie.")
        if event == "console.person.revoke":
            return {"devices": f"{actor} odłączył(a) urządzenia.", "all": f"{actor} odebrał(a) cały dostęp.",
                    "pause": f"{actor} włączył(a) przerwę."}.get(params.get("mode"), f"{actor}: odebranie dostępu.")
        if event == "device.enroll":
            return "Urządzenie zarejestrowane w sieci biura."
        if event == "device.revoke":
            return f"Urządzenie {params.get('name') or params.get('node_id')} odłączone od sieci biura."
        return texts.get(event, f"{event} ({actor})")

    # --- single-action pages (TOTP confirmation) ---------------------------------------------------------
    def person_action(self, row: dict, action: str, resend: bool) -> str:
        person, login = row["person"], row["login"]
        name = person.get("full_name") or login
        back = f"osoby/{login}/{action}"
        hidden = self.hidden(login=login)
        if action == "link":
            send = ""
            if resend and person.get("email"):
                send = (f'<label class="check"><input type="checkbox" name="send_email" value="1"> <span>Wyślij link '
                        f'także e-mailem na {h(person.get("email"))}</span></label>')
            body = ("<p>Nowy jednorazowy link (24 godziny) do ustawienia hasła w CRM. Poprzedni link przestanie działać. "
                    "Jeśli osoba ma już hasło, link pozwoli ustawić nowe (np. po zapomnieniu hasła).</p>"
                    + self.form("osoby/link", hidden + send, "Utwórz nowy link", busy="Tworzenie linku…", back=back))
            title = f"Nowy link do CRM — {name}"
        elif action == "2fa":
            send = ""
            if resend and person.get("email"):
                send = (f'<label class="check"><input type="checkbox" name="send_email" value="1"> <span>Wyślij link '
                        f'także e-mailem na {h(person.get("email"))}</span></label>')
            body = ("<p>Gdy osoba zgubiła telefon z aplikacją z kodem do CRM. CRM usunie jej kod (2FA) i wyloguje ją "
                    "wszędzie, a panel pokaże raz nowy link (24 godziny). Osoba zaloguje się swoim hasłem albo przez "
                    "link i zeskanuje nowy kod w aplikacji na nowym telefonie. Zgubione urządzenie odłącz też od sieci biura "
                    "(„Odbierz dostęp” → „Zgubione albo skradzione urządzenie”).</p>"
                    + self.form("osoby/reset-2fa", hidden + send, "Wyłącz 2FA w CRM i utwórz link",
                                busy="Wyłączanie 2FA…", back=back))
            title = f"Zgubiony telefon — {name}"
        elif action == "crm":
            em = self.uid("email")
            send = ('<label class="check"><input type="checkbox" name="send_email" value="1"> <span>Wyślij link także '
                    "e-mailem</span></label>" if resend else "")
            body = (f"<p>Konto w CRM z rolą: {self.role_html(person.get('role'))}. Hasło ustawi {h(name)} sam(a) przez "
                    "jednorazowy link.</p>"
                    + self.form("osoby/crm", hidden + self.field(
                        "Adres e-mail (login do CRM)",
                        f'<input id="{em}" name="email" type="email" required maxlength="254" autocapitalize="none" '
                        f'spellcheck="false" value="{h(person.get("email"))}">') + send,
                        "Załóż konto w CRM", busy="Zakładanie konta…", back=back))
            title = f"Konto w CRM — {name}"
        elif action == "haslo":
            body = ("<p>Nowe hasło startowe do panelu. Obecne hasło przestanie działać, a przy logowaniu trzeba będzie "
                    "ustawić własne. Kod z aplikacji się nie zmienia.</p>"
                    + self.form("osoby/haslo-startowe", hidden, "Ustaw nowe hasło startowe", busy="Generowanie…",
                                back=back))
            title = f"Nowe hasło startowe — {name}"
        elif action == "kod":
            body = ("<p>Nowy kod do aplikacji uwierzytelniającej (TOTP) dla panelu. Stary kod przestanie działać od razu. "
                    "Nowy kod pokażemy na ekranie — zeskanuj go przy tej osobie.</p>"
                    + self.form("osoby/kod", hidden, "Utwórz nowy kod", busy="Generowanie…", back=back))
            title = f"Nowy kod do aplikacji — {name}"
        else:  # rola
            role = person.get("role")
            options = "".join(
                f'<label class="choice"><input type="radio" name="role" value="{key}"{" checked" if key == role else ""}>'
                f'<span><b>{h(people.ROLE_LABELS[key])}</b><span class="d">{h(ROLE_TEXT[key])}</span></span></label>'
                for key in ("pracownik", "asystent", "administrator"))
            body = self.form("osoby/rola", hidden + f'<div class="choices">{options}</div>',
                             "Zmień rolę", busy="Zmienianie roli…", back=back) + (
                '<ul class="consequences"><li><strong>Na administratora:</strong> urządzenia osoby dostaną dostęp do '
                "panelu, a osoba konto w panelu (hasło startowe i kod pokażemy raz).</li><li><strong>Z administratora "
                "na pracownika:</strong> konto w panelu zostanie usunięte, a urządzenia biura odłączone — osoba doda je "
                "ponownie jako swoje urządzenia.</li></ul>")
            title = f"Zmień rolę — {name}"
        return self.page(title, f'<p class="hint"><a href="{BASE}/osoby/{h(login)}">← {h(name)}</a></p>'
                         f'<div class="card">{body}</div>', active="osoby")

    def device_add(self, row: dict) -> str:
        person, login = row["person"], row["login"]
        name = person.get("full_name") or login
        lab, ttl = self.uid("label"), self.uid("ttl")
        android = ('<div class="card"><h2>' + icon("devices") + " Telefon z Androidem</h2>"
                   "<p>Osoba zeskanuje dwa kody — może to zrobić sama.</p>"
                   + self.form("osoby/klucz", self.hidden(login=login, device="android")
                               + self.field("Nazwa urządzenia (nieobowiązkowo)",
                                            f'<input id="{lab}" name="device_label" type="text" maxlength="40" '
                                            'placeholder="np. telefon służbowy">')
                               + f'<fieldset class="providers" id="{ttl}"><legend>Ważność klucza</legend>'
                               f'<label class="check"><input type="radio" name="key_ttl" value="{contract.PREAUTH_TTL}" '
                               "checked> <span>Osoba jest obok mnie — 30 minut</span></label>"
                               f'<label class="check"><input type="radio" name="key_ttl" '
                               f'value="{contract.PREAUTH_TTL_CARD}"> <span>Wydrukuję i przekażę później — 24 godziny'
                               "</span></label></fieldset>",
                               "Utwórz klucz", busy="Tworzenie klucza…", back=f"osoby/{login}/urzadzenie") + "</div>")
        others = ('<div class="grid-2">'
                  f'<a class="card" href="{BASE}/osoby/{h(login)}/zatwierdz?urzadzenie=iphone"><h2>{icon("devices")} '
                  "iPhone</h2><p class=\"muted\">Zatwierdzisz telefon kodem, który pokaże aplikacja Tailscale. "
                  "Zrób to razem z osobą.</p></a>"
                  f'<a class="card" href="{BASE}/osoby/{h(login)}/zatwierdz?urzadzenie=computer"><h2>{icon("laptop")} '
                  "Komputer</h2><p class=\"muted\">Windows albo Mac: krótkie polecenie i kod do zatwierdzenia.</p></a></div>")
        count = len(row["nodes"])
        warn = (f'<div class="flash info">{icon("info")}<div>{h(name)} ma już {count} urządzenia. Każde dodatkowe to '
                "kolejny telefon albo komputer do zabezpieczenia.</div></div>" if count >= 3 else "")
        return self.page(f"Dodaj urządzenie — {name}",
                         f'<p class="hint"><a href="{BASE}/osoby/{h(login)}">← {h(name)}</a></p>' + warn + android
                         + others, active="osoby")

    def approve_page(self, row: dict, device: str, server: str) -> str:
        person, login = row["person"], row["login"]
        name = person.get("full_name") or login
        what = "komputer" if device == "computer" else "iPhone’a"
        if device == "computer":
            steps = ("<li><span>Instaluje <strong>Tailscale</strong> ze strony tailscale.com/download.</span></li>"
                     "<li><span>Otwiera Terminal (Mac) albo PowerShell jako administrator (Windows) i wpisuje:"
                     f'<p class="secret" style="font-size:.9rem">tailscale up --login-server={h(server)}</p></span></li>'
                     "<li><span>Otworzy się strona z kodem rejestracji.</span></li><li><span>Pokazuje Ci tę stronę."
                     "</span></li>")
        else:
            steps = ("<li><span>Instaluje <strong>Tailscale</strong> z App Store. Nie loguje się kontem Apple, Google ani "
                     "Microsoft.</span></li>"
                     "<li><span>W Tailscale wybiera logowanie na innym serwerze („Use a custom coordination server”) i "
                     "wpisuje adres — albo skanuje kod A aparatem."
                     f'<div class="qr-row">{self.qr_letter(server, "A", f"<code>{h(server)}</code>")}</div></span></li>'
                     "<li><span>Stuka „Log in”. Otworzy się strona z kodem rejestracji.</span></li>"
                     "<li><span>Pokazuje Ci ten ekran.</span></li>")
        code, lab = self.uid("code"), self.uid("label")
        form = self.form("osoby/zatwierdz", self.hidden(login=login, device=device)
                         + self.field(f"Kod z urządzenia ({name})",
                                      f'<input class="code" id="{code}" name="auth_code" type="text" required '
                                      'maxlength="2048" autocomplete="off" autocapitalize="none" spellcheck="false" '
                                      'placeholder="hskey-authreq-…">',
                                      "Przepisz kod dokładnie (wielkość liter ma znaczenie) albo wklej cały adres strony "
                                      "z urządzenia. Wystarczy też ostatnie 24 znaki.")
                         + self.field("Nazwa urządzenia (nieobowiązkowo)",
                                      f'<input id="{lab}" name="device_label" type="text" maxlength="40">')
                         + f'<div class="flash warn">{icon("alert")}<div><strong>Zatwierdzaj tylko urządzenie, które '
                           f"widzisz.</strong> Kod musi pochodzić z ekranu urządzenia {h(name)}, które masz przed sobą. "
                           "Kod od kogoś obcego dałby mu dostęp do CRM.</div></div>",
                         f"Zatwierdź {'komputer' if device == 'computer' else 'telefon'}", busy="Zatwierdzanie…",
                         back=f"osoby/{login}/zatwierdz")
        body = (f'<p class="hint"><a href="{BASE}/osoby/{h(login)}">← {h(name)}</a></p><div class="two">'
                f'<div class="card"><h2>Co robi {h(name)}</h2><ol class="steplist">{steps}</ol></div>'
                f'<div class="card"><h2>Co robisz Ty</h2>{form}'
                '<details class="more"><summary>Szczegóły</summary><div><p>To <code>auth-id</code> z Headscale (strona '
                f"„Machine registration”). Panel wykona <code>headscale auth register --auth-id … --user {h(login)}</code>. "
                "Kod jest ważny ok. 15 minut — potem osoba stuka „Log in” jeszcze raz.</p></div></details></div></div>")
        return self.page(f"Zatwierdź {what} — {name}", body, active="osoby",
                         intro="Zrób to razem z osobą. Potrzebne jest jej urządzenie i 5 minut.")

    def approve_done(self, res: dict, row: dict | None) -> str:
        data = res.get("data") if isinstance(res.get("data"), dict) else {}
        person = data.get("person") if isinstance(data.get("person"), dict) else {}
        login = person.get("login") or ""
        name = person.get("full_name") or login
        account = (row or {}).get("account") or {}
        parts = [f'<div class="flash ok">{icon("check")}<div><strong>{h(res.get("message"))}</strong> Na urządzeniu '
                 "Tailscale pokazuje teraz „Connected”.</div></div>"]
        if row is not None and (row["person"].get("crm_id") is None or not account.get("password_set")):
            parts.append(f'<div class="card"><h2>Co dalej</h2><p>{h(name)} nie ustawił(a) jeszcze hasła do CRM. Karta '
                         "ma kod do ustawienia hasła (krok 3). Karta zginęła?</p>"
                         f'<div class="actions" style="margin-top:.25rem"><a class="btn" href="{BASE}/osoby/{h(login)}/link">'
                         f'Nowy link do CRM</a><a class="btn secondary" href="{BASE}/osoby">Wróć do Osób</a></div></div>')
        else:
            parts.append(f'<div class="actions"><a class="btn" href="{BASE}/osoby/{h(login)}">Wróć do osoby</a>'
                         f'<a class="btn secondary" href="{BASE}/osoby">Wróć do Osób</a></div>')
        return self.page(f"Urządzenie zatwierdzone — {name}", "".join(parts), active="osoby")

    # --- taking access away ---------------------------------------------------------------------------------
    def revoke_page(self, row: dict, mode: str, last_admin: bool) -> str:
        person, login = row["person"], row["login"]
        name = person.get("full_name") or login
        me, posel = login == self.user, person.get("role") == "posel"
        full_allowed = not (me or posel or (person.get("panel") and last_admin))
        if person.get("state") == "removed":
            full_allowed, mode = True, "all"
        nodes = row["nodes"]
        boxes = "".join(
            f'<span class="opt"><input type="checkbox" name="node_{h(n.get("id"))}" value="1" '
            f'aria-label="{h(self.node_label(n, person))}"> {h(self.node_label(n, person))} — '
            f'{"połączone teraz" if n.get("online") else "ostatnio " + self.t(n.get("last_seen"))}</span>'
            for n in nodes)
        choices = []
        if nodes and person.get("state") != "removed":
            choices.append(("devices", "Zgubione albo skradzione urządzenie",
                            "Odłączamy wybrane urządzenie. Osoba dalej pracuje na pozostałych.",
                            f'<span class="sub">{boxes}</span>',
                            ["Odłączymy zaznaczone urządzenia od sieci biura. Od razu stracą dostęp do CRM i panelu.",
                             "Konto w CRM i panelu zostaje."]))
        if full_allowed:
            count = len(nodes)
            effects = [f"Odłączymy urządzenia ({count}) od sieci biura. Od razu stracą dostęp do CRM i panelu."
                       if count else "Unieważnimy klucze urządzeń, których osoba jeszcze nie użyła."]
            if person.get("crm_id"):
                effects.append("Zablokujemy konto w CRM i wylogujemy je wszędzie. Sprawy, notatki i historia z nazwiskiem "
                               "osoby zostają.")
            if person.get("panel"):
                effects.append("Usuniemy konto w panelu biura.")
            effects.append(f"{name} trafi do zakładki „Byłe osoby”. Powrót do pracy = ponowne „Dodaj osobę” (nowa karta).")
            choices.append(("all", "Osoba kończy pracę w biurze", "Odbieramy wszystko: urządzenia, CRM i panel.", "",
                            effects))
            if person.get("state") == "active":
                choices.append(("pause", "Przerwa (urlop, choroba)",
                                "Blokujemy logowanie do CRM i panelu. Urządzenia zostają. Odblokujesz jednym przyciskiem.",
                                "", ["Zablokujemy logowanie do CRM i wylogujemy osobę wszędzie.",
                                     "Zablokujemy logowanie do panelu biura (jeśli ma konto).",
                                     "Urządzenia zostają w sieci biura."]))
        if not choices:
            body = ('<div class="card"><p>Ta osoba nie ma urządzeń do odłączenia.</p></div>'
                    + self.revoke_limits(me, posel, last_admin))
            return self.page(f"Odbierz dostęp — {name}", body, active="osoby")
        keys = [c[0] for c in choices]
        selected = mode if mode in keys else ("all" if "all" in keys else keys[0])
        cards = "".join(
            f'<label class="choice"><input type="radio" name="mode" value="{key}"{" checked" if key == selected else ""}>'
            f'<span><b>{h(title)}</b><span class="d">{h(text)}</span>{extra}'
            '<span class="sub"><strong>Co się stanie:</strong><ul class="consequences">'
            + "".join(f"<li>{h(e)}</li>" for e in effects) + "</ul></span></span></label>"
            for key, title, text, extra, effects in choices)
        technical = ('<details class="more"><summary>Szczegóły techniczne</summary><div><ul>'
                     "<li>Sieć biura: usunięcie węzłów osoby i jej użytkownika z listy personelu (nieużyte klucze "
                     "unieważnione).</li><li>CRM: blokada konta (ban) + unieważnienie sesji i tokenów; profil i dane "
                     "zostają.</li><li>Panel: konto usunięte, otwarte sesje wylogowane od razu.</li>"
                     "<li>Jedno żądanie, jeden kod TOTP, wynik i wpis w dzienniku osobno dla każdego systemu.</li>"
                     "</ul></div></details>")
        form = self.form("osoby/odbierz", self.hidden(login=login) + f'<div class="choices">{cards}</div>' + technical,
                         "Odbierz dostęp", style="danger", busy="Odbieranie dostępu…", back=f"osoby/{login}/odbierz",
                         note="Serwer odłącza urządzenia i blokuje konta. To trwa kilkanaście sekund.")
        body = (f'<p class="hint"><a href="{BASE}/osoby/{h(login)}">← {h(name)}</a></p>'
                f'<div class="card"><h2>Co się stało?</h2>{form}</div>' + self.revoke_limits(me, posel, last_admin))
        return self.page(f"Odbierz dostęp — {name}", body, active="osoby", intro="Działa od razu. Dane w CRM zostają.")

    @staticmethod
    def revoke_limits(me: bool, posel: bool, last_admin: bool) -> str:
        return (f'<div class="flash info">{icon("info")}<div>Nie możesz odebrać dostępu sobie ani ostatniemu '
                "administratorowi biura. Konto Posła blokuje tylko dostawca na wniosek biura. Zgubione urządzenie "
                "możesz odłączyć każdemu.</div></div>")

    def revoke_steps(self, res: dict, data: dict) -> str:
        items = []
        for step in data["steps"]:
            if not isinstance(step, dict):
                continue
            system = step.get("system")
            ok = step.get("ok") is True
            if data.get("mode") == "resume":
                title = {"crm": "Logowanie do CRM odblokowane", "panel": "Logowanie do panelu odblokowane"}.get(system)
            elif data.get("mode") == "pause":
                title = {"crm": "Logowanie do CRM zablokowane", "panel": "Logowanie do panelu zablokowane"}.get(system)
            else:
                title = {"devices": f"Urządzenia odłączone ({step.get('count', 0)})", "crm": "Konto w CRM zablokowane",
                         "panel": "Konto w panelu usunięte"}.get(system)
            if not ok:
                title = f"Nie udało się: {STEP_NAMES.get(system, system).lower()}"
            detail = step.get("detail") if not ok else ", ".join(x for x in step.get("names") or [] if x)
            if not ok and system == "crm" and any(s.get("system") == "devices" and s.get("ok") for s in data["steps"]):
                detail = (detail or "") + " Urządzenia są już odłączone, więc osoba i tak nie otworzy CRM."
            items.append(f'<li><span class="mark{"" if ok else " warn"}">{"✓" if ok else "!"}</span><span>'
                         f'<strong>{h(title)}</strong>' + (f"<small>{h(detail)}</small>" if detail else "")
                         + "</span></li>")
        retry = ""
        login = data.get("login")
        if res.get("status") != "ok" and data.get("mode") == "all" and login:
            retry = (f'<div class="actions"><a class="btn secondary" href="{BASE}/osoby/{h(login)}/odbierz?tryb=all">'
                     "Spróbuj ponownie</a></div>")
        after = ""
        if res.get("status") == "ok" and data.get("mode") == "all":
            after = ("<h3>Warto jeszcze</h3><ul><li>Zmień wspólne hasła, które ta osoba znała (np. Wi-Fi biura, skrzynka "
                     "biura).</li><li>Odbierz klucze i identyfikator do biura.</li></ul>")
        return f'<div class="card"><ul class="result-list">{"".join(items)}</ul>{retry}{after}</div>'

    # --- result cards ------------------------------------------------------------------------------------------
    def crm_link_card(self, d: dict) -> str:
        person = d.get("person") if isinstance(d.get("person"), dict) else {}
        link = d.get("link") if isinstance(d.get("link"), str) else ""
        return (f'<div class="card"><h2>Link do CRM dla: {h(person.get("full_name"))}</h2>'
                f'<p>Login do CRM: <code>{h(person.get("email"))}</code>. Przekaż link osobiście — kto ma link, ustawi '
                "hasło do konta.</p>"
                + self.secret_words(link, "Jednorazowy link do ustawienia hasła")
                + self.qr_block(link, "Ustawienie hasła do CRM (zeskanuj telefonem osoby)")
                + "<ol><li>Osoba otwiera link na urządzeniu podłączonym do sieci biura — poza nią CRM nie działa.</li>"
                  "<li>Ustawia hasło: co najmniej 12 znaków, wielka i mała litera, cyfra, znak specjalny.</li>"
                  "<li>Skanuje kod do aplikacji uwierzytelniającej, który pokaże CRM.</li></ol>"
                  '<p class="hint">Link jest jednorazowy i ważny 24 godziny. Zniknie z panelu po 10 minutach.</p></div>')

    def device_key_card(self, d: dict) -> str:
        key = d.get("key") if isinstance(d.get("key"), dict) else {}
        server = key.get("login_server") or d.get("login_server") or ""
        until = self.t(key.get("expires_at"))
        if d.get("device") == "computer":
            how = ("<h3>Komputer</h3><p>Zainstaluj Tailscale i w terminalu administratora wpisz:</p>"
                   f'<p class="secret">tailscale up --login-server={h(server)} --auth-key={h(key.get("key"))}</p>')
        else:
            how = ("<ol><li>Zainstaluj Tailscale ze Sklepu Play. Nie loguj się kontem Google.</li>"
                   "<li>Stuknij ⋮ (menu) → „Use an alternate server”, zeskanuj kod A i wklej adres.</li>"
                   "<li>W tym samym menu stuknij „Use an auth key”, zeskanuj kod B i wklej.</li>"
                   "<li>Gotowe, gdy Tailscale pokazuje „Connected”.</li></ol>"
                   f'<div class="qr-row">{self.qr_letter(server, "A", f"Adres serwera<br><code>{h(server)}</code>")}'
                   + self.qr_letter(key.get("key") or "", "B", f'Klucz<br><span class="until">ważny do {until}</span>')
                   + "</div>")
        person = d.get("person") if isinstance(d.get("person"), dict) else {}
        return (f'<div class="card"><h2>Klucz urządzenia: {h(person.get("full_name"))}</h2>'
                f"<p>Jednorazowy, ważny do <strong>{until}</strong>. Urządzenie dostanie dostęp "
                f"{'do CRM i panelu' if person.get('panel') else 'do CRM'}.</p>{how}"
                '<p class="hint">Klucz zniknie z panelu po 10 minutach i nie da się go odtworzyć.</p></div>')

    def panel_card(self, panel: dict, panel_url: str | None) -> str:
        return (f'<div class="card"><h2>Konto w panelu biura</h2>'
                f'<p>Login: <code>{h(panel.get("login"))}</code>'
                + (f' · adres: <code>{h(panel_url)}</code>' if panel_url else "") + "</p>"
                f'<h3>Hasło startowe</h3><p class="secret">{h(panel.get("initial_password"))}</p>'
                "<p>Przy pierwszym logowaniu panel poprosi o własne hasło.</p></div>"
                + self.totp_result(panel))

    # --- joining people from before 0.3.0 ------------------------------------------------------------------
    def import_page(self, entry: dict, accounts: list[dict], login_suggestion: str) -> str:
        name = entry.get("full_name") or ""
        fn, lg, cr = self.uid("full_name"), self.uid("login"), self.uid("crm")
        options = ['<option value="">— bez konta CRM —</option>']
        preselect = (entry.get("crm") or {}).get("id")
        for account in accounts:
            selected = " selected" if account.get("id") == preselect else ""
            options.append(f'<option value="{h(account.get("id"))}"{selected}>{h(account.get("full_name"))} · '
                           f'{h(account.get("email"))} ({h(people.ROLE_LABELS.get(account.get("role"), "?"))})</option>')
        if entry.get("login"):
            login_field = (self.hidden(login=entry["login"])
                           + f"<p>Login w sieci biura i w panelu: <code>{h(entry['login'])}</code></p>")
        else:
            login_field = self.field("Login w sieci biura i w panelu",
                                     f'<input id="{lg}" name="login" type="text" required maxlength="41" '
                                     f'autocapitalize="none" spellcheck="false" value="{h(login_suggestion)}">',
                                     "Małe litery, bez polskich znaków. Nie da się go później zmienić.")
        body = ('<div class="card"><p>Łączymy konto sprzed wersji 0.3.0 z osobą na liście. Nic się nie zmienia w '
                "dostępie — panel zacznie tylko pokazywać urządzenia i konta tej osoby razem.</p>"
                + self.form("osoby/polacz", login_field
                            + self.field("Imię i nazwisko", f'<input id="{fn}" name="full_name" type="text" required '
                                                             f'maxlength="200" value="{h(name)}">')
                            + self.field("Konto w CRM", f'<select id="{cr}" name="crm_id">{"".join(options)}</select>',
                                         "Rola osoby to rola tego konta w CRM."),
                            "Połącz z osobą", busy="Łączenie…", back="osoby") + "</div>")
        return self.page("Połącz z osobą", f'<p class="hint"><a href="{BASE}/osoby">← Osoby</a></p>' + body,
                         active="osoby")

    def assign_page(self, node: dict, rows: list[dict]) -> str:
        options = "".join(f'<option value="{h(r["login"])}">{h(r["person"].get("full_name"))} ({h(r["login"])})</option>'
                          for r in rows)
        pid = self.uid("person")
        body = (f'<div class="card"><p>Urządzenie <strong>{h(node.get("name"))}</strong> '
                f'({h(self.access_of(node))}) nie ma przypisanej osoby. Wybierz właściciela.</p>'
                + self.form("osoby/przypisz", self.hidden(node_id=node.get("id"))
                            + self.field("Osoba", f'<select id="{pid}" name="login" required>{options}</select>'),
                            "Przypisz", busy="Zapisywanie…", back="osoby/urzadzenia") + "</div>")
        return self.page("Przypisz urządzenie", f'<p class="hint"><a href="{BASE}/osoby/urzadzenia">← Wszystkie '
                                                "urządzenia</a></p>" + body, active="osoby")

    def detach_page(self, node: dict, owner: dict | None) -> str:
        who = f" ({h(owner.get('full_name'))})" if owner else ""
        body = (f'<div class="card"><p>Odłączyć urządzenie <strong>{h(node.get("name"))}</strong>{who} od sieci biura? '
                "Od razu straci dostęp do CRM"
                + (" i panelu" if contract.TAG_OFFICE_DEVICE in (node.get("tags") or []) else "")
                + ". Żeby wróciło, trzeba je dodać od nowa.</p>"
                + self.form("osoby/odlacz", self.hidden(node_id=node.get("id")), "Odłącz urządzenie", style="danger",
                            busy="Odłączanie…", back=f"osoby/urzadzenia/{node.get('id')}/odlacz") + "</div>")
        return self.page("Odłącz urządzenie", f'<p class="hint"><a href="{BASE}/osoby/urzadzenia">← Wszystkie '
                                              "urządzenia</a></p>" + body, active="osoby")
