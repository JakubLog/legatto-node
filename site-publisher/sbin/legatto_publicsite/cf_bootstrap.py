"""legatto-cf-bootstrap — one-time setup of the office's own Cloudflare account
(D14/U5). Runs on the server, only from the cf_bootstrap role in a
break-glass window.

The office admin creates a short-lived bootstrap USER token (TTL 1 h, client
IP filter = the server's public IPv4) in the office account; it is given on
stdin and never written anywhere. Before anything is created, a read-only probe
checks the token: a user token (not account-owned), active, seeing the office
zone, and one GET per permission of the token template. With it the tool
creates (idempotently):

  * queues `forms` and `forms-dlq` (14 days retention) with HTTP pull consumers,
  * the Turnstile widget for the site host (action checked by the Worker),
  * the Pages project with the site host as custom domain,
  * three office tokens, each limited to the server's public IPv4:
      queues  -> Queues Write                                      (intake fetch)
      pages   -> Pages Write, Workers Scripts Write (account) +
                 Workers Routes Write (zone)                       (publisher, Worker deploy)
      dns     -> DNS Write + Zone Read on the office zone only      (lego DNS-01)
    written straight into /etc/credstore.encrypted (systemd-creds),
  * the Worker secrets (new Ed25519 signing key, IP hash key, Turnstile
    secret), pending for the next legatto-worker-deploy,
and finally deletes the bootstrap token. Nothing secret is printed: stdout is
one JSON object with ids only; cloudflare.json holds the same ids.

Exit codes: 0 OK, 1 error, 2 usage, 3 locked, 4 precondition,
40 Cloudflare API refused a step (message names the step, never a token),
41 the token failed the probe (nothing changed in Cloudflare; the message lists
every problem, in Polish and English, one per line after the first).
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import sys
from typing import Any, NoReturn

from . import common, worker_deploy
from .cfapi import CfClient, CfError
from .common import fail, path

TOOL = "legatto-cf-bootstrap"
EXIT_CF = 40
EXIT_PROBE = 41
QUEUE = "forms"
DLQ = "forms-dlq"
RETENTION_SECONDS = 1_209_600  # 14 days (Workers Paid maximum)
CONSUMER_SETTINGS = {"batch_size": 50, "max_retries": 100, "visibility_timeout_ms": 900_000, "retry_delay": 300}
WIDGET_NAME = "legatto-forms"
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{20,200}$")
PERMISSIONS = {
    "queues": {"account": ["Queues Write"], "zone": []},
    "pages": {"account": ["Pages Write", "Workers Scripts Write"], "zone": ["Workers Routes Write"]},
    "dns": {"account": [], "zone": ["DNS Write", "Zone Read"]},
}
CREDENTIAL_FOR = {"queues": common.CRED_CF_QUEUES, "pages": common.CRED_CF_PAGES, "dns": common.CRED_CF_DNS}

# Read-only probe of the bootstrap token: one GET per permission of the token
# template (legatto-infra scripts/office/legatto_office.py CF_TOKEN_CHECKLIST and
# the cf_bootstrap role list the same names). The endpoint for each one accepts
# only that permission among the template's (Cloudflare API reference, "Accepted
# token permissions"), with two exceptions where no such GET exists: the queue
# list also accepts Workers Scripts, the widget list also Account Settings. A GET
# proves the Read half only; Read instead of Edit still fails later with exit 40.
# The known Turnstile failure (an account-owned token cannot manage widgets,
# canary 2026-12) is caught by the user-token check (GET /user/tokens/verify).
ACCOUNT_PROBES = (
    ("Account API Tokens Edit", "/tokens/permission_groups"),
    ("Queues Edit", "/queues"),
    ("Pages Edit", "/pages/projects"),
    ("Workers Scripts Edit", "/workers/scripts"),
    ("Turnstile Edit", "/challenges/widgets"),
    ("Account Settings Read", "/roles"),
)
ZONE_PROBES = (
    ("DNS Edit", "/dns_records"),
    ("Workers Routes Edit", "/workers/routes"),
)
DENIED = (401, 403)  # HTTP status of a token without the permission


class Step:
    """Names the Cloudflare step in errors (exit 40) without echoing any value."""

    def __init__(self, name: str) -> None:
        self.name = name

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: object, exc: object, _tb: object) -> bool:
        if isinstance(exc, CfError):
            raise common.ToolError(f"Cloudflare step '{self.name}' failed: {exc}", EXIT_CF) from None
        return False


def _probe_failed(problems: list[str]) -> NoReturn:
    fail("\n".join([
        "Token Cloudflare nie przeszedł sprawdzenia, w Cloudflare nic nie zmieniono / "
        "the Cloudflare token failed the check, nothing was changed in Cloudflare:",
        *(f"- {problem}" for problem in problems),
        "Popraw token (Edit) albo utwórz nowy token użytkownika (My Profile > API Tokens) z linku z `make onboard` / "
        "fix the token (Edit) or create a new user token (My Profile > API Tokens) from the `make onboard` link.",
    ]), EXIT_PROBE)


def _missing(permission: str) -> str:
    return f"brak uprawnienia {permission} / missing permission {permission}"


def _account_owned(client: CfClient) -> bool:
    """True when an account verifies the token: an account-owned token (Manage Account >
    API Tokens), which Cloudflare does not allow to manage Turnstile widgets."""
    try:
        for account in client.call("GET", "/accounts") or []:
            if (client.call("GET", f"/accounts/{account['id']}/tokens/verify") or {}).get("status") == "active":
                return True
    except (CfError, KeyError, TypeError):
        return False
    return False


def _verify_user_token(client: CfClient) -> None:
    with Step("verify token"):
        try:
            info = client.call("GET", "/user/tokens/verify") or {}
        except CfError as err:
            if "from location" in str(err):  # 9109: the client IP filter does not match
                seen = str(err).rsplit("location:", 1)[-1].split(";")[0].strip()
                _probe_failed([f"filtr IP tokena nie pasuje do adresu serwera widzianego przez Cloudflare ({seen}) / "
                               f"the token's client IP filter does not match the server address Cloudflare sees ({seen})"])
            if err.status not in DENIED:
                raise
            if _account_owned(client):
                _probe_failed(["to token konta (Manage Account > API Tokens), potrzebny token użytkownika "
                               "(My Profile > API Tokens): token konta nie obsługuje Turnstile / "
                               "this is an account-owned token, a user token (My Profile > API Tokens) is needed: "
                               "account tokens cannot manage Turnstile"])
            _probe_failed(["token nieważny, wygasły albo usunięty / the token is invalid, expired or deleted"])
    status = info.get("status")
    if status != "active":
        _probe_failed([f"token nieaktywny (status {status}) / the token is not active (status {status})"])


def _account(client: CfClient, wanted: str | None) -> str:
    with Step("list accounts"):
        accounts = client.list_all("/accounts")
    ids = [a["id"] for a in accounts]
    if not ids:
        _probe_failed(["token nie obejmuje żadnego konta (Account Resources) / the token covers no account (Account Resources)"])
    if wanted:
        if wanted not in ids:
            fail(f"account {wanted} is not visible to the bootstrap token", common.EXIT_PRECONDITION)
        return wanted
    if len(ids) != 1:
        fail(f"the bootstrap token sees {len(ids)} accounts; pass --account-id", common.EXIT_USAGE)
    return ids[0]


def _denied(client: CfClient, permission: str, api_path: str) -> bool:
    with Step(f"probe {permission}"):
        try:
            client.call("GET", api_path)
        except CfError as err:
            if err.status in DENIED:
                return True
            raise
    return False


def _probe(client: CfClient, account: str, domain: str) -> str:
    """Every problem of the token at once, before the first change; returns the zone id."""
    problems = [_missing(name) for name, suffix in ACCOUNT_PROBES
                if _denied(client, name, f"/accounts/{account}{suffix}")]
    zone = None
    with Step("probe Zone Read"):
        try:
            zones = client.call("GET", f"/zones?name={domain}&account.id={account}") or []
        except CfError as err:
            if err.status not in DENIED:
                raise
            zones = None
    if zones is None:
        problems.append(_missing("Zone Read"))
    elif not zones:
        problems.append(f"strefa {domain} niewidoczna: brak Zone Read albo strefa poza Zone Resources tokena (lub poza kontem) / "
                        f"zone {domain} not visible: Zone Read missing, or the zone is not in the token's Zone Resources "
                        f"(or not in this account)")
    else:
        zone = zones[0]["id"]
        problems += [_missing(name) for name, suffix in ZONE_PROBES
                     if _denied(client, name, f"/zones/{zone}{suffix}")]
    if zone is None:
        names = ", ".join(name for name, _ in ZONE_PROBES)
        problems.append(f"{names}: niesprawdzone bez strefy / not checked without the zone")
    if problems:
        _probe_failed(problems)
    assert zone is not None
    return zone


def _queue(client: CfClient, account: str, name: str, dead_letter: str | None) -> str:
    with Step(f"queue {name}"):
        existing = [q for q in client.list_all(f"/accounts/{account}/queues") if q.get("queue_name") == name]
        if existing:
            queue_id = existing[0]["queue_id"]
        else:
            created = client.call("POST", f"/accounts/{account}/queues",
                                  {"queue_name": name, "settings": {"message_retention_period": RETENTION_SECONDS}})
            queue_id = created["queue_id"]
        consumers = client.call("GET", f"/accounts/{account}/queues/{queue_id}/consumers") or []
        if not any(c.get("type") == "http_pull" for c in consumers):
            body: dict[str, Any] = {"type": "http_pull", "settings": CONSUMER_SETTINGS}
            if dead_letter:
                body["dead_letter_queue"] = dead_letter
            client.call("POST", f"/accounts/{account}/queues/{queue_id}/consumers", body)
    return queue_id


def _widget(client: CfClient, account: str, site: str, need_secret: bool) -> tuple[str, str | None]:
    with Step("turnstile widget"):
        widgets = [w for w in client.list_all(f"/accounts/{account}/challenges/widgets") if w.get("name") == WIDGET_NAME]
        if not widgets:
            created = client.call("POST", f"/accounts/{account}/challenges/widgets",
                                  {"name": WIDGET_NAME, "domains": [site], "mode": "managed", "region": "world"})
            return created["sitekey"], created["secret"]
        sitekey = widgets[0]["sitekey"]
        if sorted(widgets[0].get("domains", [])) != [site]:
            client.call("PUT", f"/accounts/{account}/challenges/widgets/{sitekey}",
                        {"name": WIDGET_NAME, "domains": [site], "mode": widgets[0].get("mode", "managed")})
        if not need_secret:
            return sitekey, None
        rotated = client.call("POST", f"/accounts/{account}/challenges/widgets/{sitekey}/rotate_secret",
                              {"invalidate_immediately": False})
        return sitekey, rotated["secret"]


def _existing_project(client: CfClient, account: str, slug: str, site: str) -> str | None:
    """The Pages project of an earlier run that stopped before cloudflare.json was written
    (that file names the project only at the end): the one serving the site, else the
    only legatto-<slug>-<hex6>. Without it a rerun would create a second project, whose
    custom domain and DNS record collide with the first one."""
    with Step("pages project"):
        projects = client.list_all(f"/accounts/{account}/pages/projects", per_page=10)
    serving = sorted(str(p.get("name")) for p in projects if site in (p.get("domains") or []))
    pattern = re.compile(rf"^legatto-{re.escape(slug)}-[0-9a-f]{{6}}$")
    ours = serving or sorted(str(p.get("name")) for p in projects if pattern.match(str(p.get("name", ""))))
    if len(ours) > 1:
        fail(f"several Pages projects may belong to this office ({', '.join(ours)}); delete the unused ones "
             f"or pass --pages-project", common.EXIT_PRECONDITION)
    return ours[0] if ours else None


def _pages(client: CfClient, account: str, zone: str, project: str, site: str) -> str:
    with Step("pages project"):
        try:
            info = client.call("GET", f"/accounts/{account}/pages/projects/{project}")
        except CfError as err:
            if err.status != 404:
                raise
            info = client.call("POST", f"/accounts/{account}/pages/projects", {"name": project, "production_branch": "main"})
        domains = client.call("GET", f"/accounts/{account}/pages/projects/{project}/domains") or []
        if not any(d.get("name") == site for d in domains):
            client.call("POST", f"/accounts/{account}/pages/projects/{project}/domains", {"name": site})
    _site_record(client, zone, site, (info or {}).get("subdomain") or f"{project}.pages.dev")
    return project


def _site_record(client: CfClient, zone: str, site: str, target: str) -> None:
    """A custom domain added through the API stays pending until its DNS record exists
    (the dashboard creates it, the API does not): proxied CNAME site -> <project>.pages.dev.
    The proxy also carries the Worker route <site>/api/*."""
    with Step("site dns record"):
        records = client.call("GET", f"/zones/{zone}/dns_records?name={site}") or []
        ours = [r for r in records if r.get("type") == "CNAME" and r.get("content") == target]
        if ours:
            if not ours[0].get("proxied"):
                client.call("PATCH", f"/zones/{zone}/dns_records/{ours[0]['id']}", {"proxied": True})
            return
        if records:
            fail(f"{site} already has DNS records ({', '.join(sorted({str(r.get('type')) for r in records}))}); "
                 f"remove them so the site can point at {target}", common.EXIT_PRECONDITION)
        client.call("POST", f"/zones/{zone}/dns_records",
                    {"type": "CNAME", "name": site, "content": target, "proxied": True, "ttl": 1,
                     "comment": "legatto: public site (Cloudflare Pages)"})


def _permission_ids(client: CfClient, account: str) -> dict[str, str]:
    with Step("permission groups"):
        groups = client.call("GET", f"/accounts/{account}/tokens/permission_groups") or []
    return {g["name"]: g["id"] for g in groups if isinstance(g, dict) and "name" in g and "id" in g}


def _create_tokens(client: CfClient, account: str, zone: str, slug: str, ipv4: str) -> dict[str, str]:
    """Replaces the office tokens (old ones with the same name are deleted first)."""
    ids = _permission_ids(client, account)
    values: dict[str, str] = {}
    with Step("office tokens"):
        existing = client.list_all(f"/accounts/{account}/tokens")
        for purpose, scopes in PERMISSIONS.items():
            name = f"legatto-{slug}-{purpose}"
            for token in existing:
                if token.get("name") == name:
                    client.call("DELETE", f"/accounts/{account}/tokens/{token['id']}")
            policies = []
            for scope, resource in (("account", f"com.cloudflare.api.account.{account}"),
                                    ("zone", f"com.cloudflare.api.account.zone.{zone}")):
                if scopes[scope]:
                    missing = [n for n in scopes[scope] if n not in ids]
                    if missing:
                        fail(f"Cloudflare permission groups not found: {', '.join(missing)}", EXIT_CF)
                    policies.append({"effect": "allow", "resources": {resource: "*"},
                                     "permission_groups": [{"id": ids[n]} for n in scopes[scope]]})
            created = client.call("POST", f"/accounts/{account}/tokens", {
                "name": name,
                "policies": policies,
                "condition": {"request_ip": {"in": [f"{ipv4}/32"]}},
            })
            values[purpose] = created["value"]
    return values


def _revoke_bootstrap(client: CfClient, account: str) -> bool:
    for verify, delete in ((f"/accounts/{account}/tokens/verify", f"/accounts/{account}/tokens/{{id}}"),
                           ("/user/tokens/verify", "/user/tokens/{id}")):
        try:
            token_id = client.call("GET", verify)["id"]
        except CfError:
            continue
        try:
            client.call("DELETE", delete.format(id=token_id))
            return True
        except CfError as err:
            common.log(f"could not delete the bootstrap token ({err.status}); delete it in the dashboard")
            return False
    common.log("could not identify the bootstrap token; delete it in the dashboard")
    return False


def run(args: argparse.Namespace, token: str) -> dict[str, Any]:
    env = common.office_env()
    site = env["LEGATTO_HOST_SITE"]
    domain = env["LEGATTO_OFFICE_DOMAIN"]
    slug = env["LEGATTO_SLUG"]
    ipv4 = env["LEGATTO_PUBLIC_IPV4"]
    proxy = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or f"http://127.0.0.1:{common.PROXY_PORT}"
    client = CfClient(token, str(path(common.P_CF_CA_BUNDLE)), proxy, os.environ.get("LEGATTO_CF_API_BASE", "https://api.cloudflare.com/client/v4"))
    previous = common.read_json(path(common.P_PUBLICSITE_ETC) / "cloudflare.json", {}) or {}

    # Read-only until the probe passes: a bad token stops here with exit 41.
    _verify_user_token(client)
    account = _account(client, args.account_id or previous.get("account_id"))
    zone = _probe(client, account, domain)
    dlq_id = _queue(client, account, DLQ, None)
    queue_id = _queue(client, account, QUEUE, DLQ)
    signer_missing = not (path(common.P_WORKER_STATE) / "signer.json").is_file()
    stage_secrets = signer_missing or args.rotate_worker_keys
    sitekey, turnstile_secret = _widget(client, account, site, stage_secrets)
    project = (previous.get("pages", {}).get("project") or args.pages_project
               or _existing_project(client, account, slug, site) or f"legatto-{slug}-{secrets.token_hex(3)}")
    _pages(client, account, zone, project, site)

    created: list[str] = []
    if args.rotate_tokens or not all((path(common.P_CREDSTORE) / c).is_file() for c in CREDENTIAL_FOR.values()):
        values = _create_tokens(client, account, zone, slug, ipv4)
        for purpose, value in values.items():
            common.encrypt_credential(CREDENTIAL_FOR[purpose], value.encode())
            created.append(CREDENTIAL_FOR[purpose])
        values.clear()

    signer_kid = None
    if stage_secrets:
        assert turnstile_secret is not None
        signer_kid = worker_deploy.stage_worker_secrets(turnstile_secret)
        turnstile_secret = None

    config = {
        "v": 1,
        "account_id": account,
        "zone_id": zone,
        "zone_name": domain,
        "site_host": site,
        "queue": {"name": QUEUE, "id": queue_id},
        "dlq": {"name": DLQ, "id": dlq_id},
        "pages": {"project": project},
        "turnstile": {"sitekey": sitekey},
        "script_name": "legatto-forms",
        "token_ip": ipv4,
        "created_at": previous.get("created_at", common.utc_now()),
        "updated_at": common.utc_now(),
    }
    common.ensure_dir(path(common.P_PUBLICSITE_ETC), 0o755)
    common.write_json_atomic(path(common.P_PUBLICSITE_ETC) / "cloudflare.json", config, 0o644)
    revoked = _revoke_bootstrap(client, account) if not args.keep_bootstrap_token else False
    return {"ok": True, "account_id": account, "zone_id": zone, "queue_id": queue_id, "dlq_id": dlq_id,
            "pages_project": project, "turnstile_sitekey": sitekey, "credentials_created": created,
            "worker_signer_kid": signer_kid, "bootstrap_token_deleted": revoked}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog=TOOL, description="One-time Cloudflare setup of the office account (token on stdin).")
    parser.add_argument("--account-id", help="needed only when the bootstrap token sees several accounts")
    parser.add_argument("--pages-project", help="Pages project name for a new project (default legatto-<slug>-<random>)")
    parser.add_argument("--rotate-tokens", action="store_true", help="replace the three office tokens")
    parser.add_argument("--rotate-worker-keys", action="store_true", help="new Worker signing/IP-hash keys and Turnstile secret")
    parser.add_argument("--keep-bootstrap-token", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--actor")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return common.EXIT_USAGE if exc.code else common.EXIT_OK

    def body() -> int:
        common.require_root()
        common.parse_actor(args.actor, TOOL)
        if sys.stdin.isatty():
            fail("the bootstrap token is read from stdin (not a terminal)", common.EXIT_USAGE)
        token = sys.stdin.readline().strip()
        if not TOKEN_RE.match(token):
            fail("stdin does not hold a Cloudflare API token", common.EXIT_USAGE)
        with common.Lock("cf-bootstrap"):
            result = run(args, token)
        common.emit(result)
        return common.EXIT_OK

    return common.main_wrapper(TOOL, body)
