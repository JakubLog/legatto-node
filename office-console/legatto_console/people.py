"""People registry of the office console („Osoby”, CONTRACT §4.3).

`/var/lib/legatto/console/people.json` (0640 root:legatto-console) is written only by the
executor and read by the panel. One entry per person, keyed by the login that is at the
same time the Headscale user, the staff entry and the console account name:

    {"v": 1, "updated_at": "<UTC>", "people": {"<login>": {
        "login", "full_name", "email" (CRM login or null), "role" (posel|administrator|pracownik|asystent),
        "panel" (console account and office devices), "crm_id" (CRM account UUID or null),
        "state" (active|paused|removed), "created_at", "created_by", "paused_at", "removed_at",
        "removed_by", "link_issued_at" (last one-time CRM link), "unfinished" (systems a
        revocation could not reach yet),
        "devices": {"<node id>": {"kind", "label", "added_at", "method"}},
        "keys": [{"key_id", "kind", "label", "expires_at", "created_at"}],   # issued, not used yet
        "waiting": [{"kind", "label", "since"}]}}}                          # approval code expected

Ownership of a node: the `devices` map (office devices are owned by the special Headscale
user tagged-devices, so only the registry knows their person), otherwise the Headscale user
of the node when that user is a registered login (staff devices). Nodes of neither kind are
shown as „bez przypisanej osoby” with an action to assign them.
"""

from __future__ import annotations

from . import contract, store, validate

ROLE_LABELS = {"posel": "Poseł", "administrator": "Administrator biura", "pracownik": "Pracownik",
               "asystent": "Asystent"}
DEVICE_LABELS = {"android": "Telefon z Androidem", "iphone": "iPhone", "computer": "Komputer"}
CRM_LINK_HOURS = 24  # validity of a one-time CRM link (GoTrue invite and recovery links)
TAGGED_USER = "tagged-devices"  # Headscale owner of tagged nodes


def empty() -> dict:
    return {"v": 1, "people": {}}


def load(location: str | None = None) -> dict:
    """The registry document; an empty one when the file is missing or broken."""
    doc = store.read_json(location or contract.path(contract.CONSOLE_PEOPLE))
    if not isinstance(doc, dict) or not isinstance(doc.get("people"), dict):
        return empty()
    doc["people"] = {k: v for k, v in doc["people"].items() if isinstance(v, dict) and validate.LOGIN_RE.fullmatch(k)}
    for person in doc["people"].values():
        person.setdefault("devices", {})
        person.setdefault("keys", [])
        person.setdefault("waiting", [])
        person.setdefault("unfinished", [])
        if not isinstance(person["devices"], dict):
            person["devices"] = {}
        for key in ("keys", "waiting", "unfinished"):
            if not isinstance(person[key], list):
                person[key] = []
    return doc


def active(doc: dict) -> dict[str, dict]:
    """People who are not removed (active or paused)."""
    return {k: v for k, v in doc["people"].items() if v.get("state") != "removed"}


def owner_index(doc: dict) -> dict[str, str]:
    """node id -> login from the registry device maps of people who are not removed."""
    index = {}
    for login, person in active(doc).items():
        for node_id in person.get("devices") or {}:
            index[str(node_id)] = login
    return index


def owner_of(node: dict, doc: dict, index: dict[str, str] | None = None) -> str | None:
    index = owner_index(doc) if index is None else index
    node_id = str(node.get("id"))
    if node_id in index:
        return index[node_id]
    user = node.get("user")
    if isinstance(user, str) and user in active(doc):
        return user
    return None


def is_server(node: dict) -> bool:
    return contract.TAG_SERVER in (node.get("tags") or [])


def is_vendor(node: dict) -> bool:
    user = node.get("user")
    return isinstance(user, str) and user.startswith("v-") and not node.get("tags")


def person_nodes(login: str, nodes: list[dict], doc: dict) -> list[dict]:
    index = owner_index(doc)
    return [n for n in nodes if not is_server(n) and not is_vendor(n) and owner_of(n, doc, index) == login]


def crm_index(accounts: list[dict]) -> dict[str, dict]:
    return {a["id"]: a for a in accounts if isinstance(a, dict) and isinstance(a.get("id"), str)}


def link_expires(person: dict) -> float | None:
    issued = person.get("link_issued_at")
    try:
        return validate.parse_utc(issued) + CRM_LINK_HOURS * 3600 if isinstance(issued, str) else None
    except ValueError:
        return None


def state(person: dict, nodes: list[dict], account: dict | None, user: dict | None, now: float) -> tuple[str, str]:
    """(label, badge class) of a person in plain Polish: what is missing, not how it works."""
    if person.get("state") == "removed":
        return ("Dostęp odebrany", "muted") if not person.get("unfinished") else ("Odbieranie niedokończone", "bad")
    if person.get("state") == "paused":
        return "Przerwa — logowanie zablokowane", "warn"
    if person.get("waiting"):
        kind = person["waiting"][0].get("kind")
        return ("Czeka na zatwierdzenie " + ("komputera" if kind == "computer" else "telefonu")), "warn"
    if person.get("crm_id") is None:
        return "Brak konta w CRM", "warn"
    if account is None:
        return "Konto CRM nieznane", "muted"
    if account.get("is_active") is False:
        return "Konto CRM zablokowane", "bad"
    if not account.get("password_set"):
        expires = link_expires(person)
        if expires is not None and expires < now:
            return "Link do CRM wygasł", "bad"
        return "Czeka na hasło do CRM", "warn"
    if person.get("panel") and isinstance(user, dict) and user.get("must_change"):
        return "Czeka na pierwsze logowanie do panelu", "warn"
    if not nodes and not person.get("keys"):
        return "Brak urządzenia", "warn"
    if not nodes:
        return "Klucz urządzenia czeka na użycie", "warn"
    return "Działa", "ok"


def initials(name: str) -> str:
    return "".join(part[0] for part in (name or "").split()[:2]).upper() or "?"


def build(doc: dict, nodes: list[dict], accounts: list[dict], users: dict[str, dict], staff: list[str],
          now: float) -> dict:
    """Everything the „Osoby” pages show, joined from the registry, the node list, the CRM accounts,
    the console accounts and the staff list (the panel never asks a tool itself)."""
    crm = crm_index(accounts)
    index = owner_index(doc)
    rows, former = [], []
    for login, person in sorted(doc["people"].items(), key=lambda kv: (kv[1].get("full_name") or kv[0]).lower()):
        mine = [n for n in nodes if not is_server(n) and not is_vendor(n) and owner_of(n, doc, index) == login] \
            if person.get("state") != "removed" else []
        account = crm.get(person.get("crm_id") or "")
        user = users.get(login)
        row = {"login": login, "person": person, "nodes": mine, "account": account, "user": user,
               "state": state(person, mine, account, user, now)}
        (former if person.get("state") == "removed" else rows).append(row)
    registered = set(active(doc))
    linked = {p.get("crm_id") for p in active(doc).values() if p.get("crm_id")}
    legacy = []
    for login in sorted((set(staff) | {u for u, d in users.items() if d.get("kind") != "emergency"
                                       and u != contract.EMERGENCY_LOGIN}) - registered):
        if login.startswith("v-"):
            continue
        user = users.get(login) or {}
        legacy.append({"kind": "login", "login": login, "full_name": user.get("display_name") or login,
                       "panel": login in users, "nodes": [n for n in nodes if n.get("user") == login]})
    for account in accounts:
        if account.get("id") not in linked and account.get("is_active") is not False:
            legacy.append({"kind": "crm", "login": None, "full_name": account.get("full_name") or account.get("email"),
                           "crm": account, "panel": False, "nodes": []})
    unowned = [n for n in nodes if not is_server(n) and not is_vendor(n) and owner_of(n, doc, index) is None
               and n.get("user") not in {x["login"] for x in legacy if x["login"]}]
    waiting = sum(len(r["person"].get("waiting") or []) for r in rows)
    return {"rows": rows, "former": former, "legacy": legacy, "unowned": unowned,
            "counts": {"people": len(rows), "devices": sum(len(r["nodes"]) for r in rows), "waiting": waiting,
                       "former": len(former), "all_devices": len([n for n in nodes if not is_server(n)])}}
