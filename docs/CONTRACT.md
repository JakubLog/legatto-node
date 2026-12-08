# Kontrakt serwera biura

Nazwy, ścieżki, formaty i interfejsy wspólne dla narzędzi działających na serwerze biura. Wartości (nazwy, adresy, porty, ścieżki, użytkownicy, jednostki) są w `contract/contract.yml`, przypięte wersje w `contract/versions.yml` — tu jest ich znaczenie i formaty wymiany danych. Kontrakt v3 (`legatto_contract_version: 3`). Numeracja sekcji jest stała, bo odwołuje się do niej kod (`CONTRACT §4.x`).

## 1. Zasady

1. **Jedno źródło nazw.** Kod nie wpisuje na sztywno nazwy sieci, adresu, portu, ścieżki, użytkownika ani jednostki. Kod na serwerze (Python, szablony w paczce) dostaje je przez `/etc/legatto/office.env`, pliki konfiguracyjne instalowane przy wdrożeniu albo stałe w kodzie z komentarzem `# contract: legatto_paths.status` (testy sprawdzają zgodność ze `contract.yml`).
2. **Zmiany kontraktu.** Zmiana niekompatybilna podbija `legatto_contract_version`, a manifest wydania wymagający nowego kontraktu ustawia `min_contract_version`.
   - v2: funkcja `getresponse` → `newsletter`; `ai` i `newsletter` z wyborem dostawców (`legatto_feature_providers`, `features.json` w formacie 2, `manifest.egress.version: 2`). Wydania od tej zmiany mają `min_contract_version: 2`. Narzędzia hosta v2 czytają jeszcze dane wydań 0.1.x (kontrakt 1): `manifest.egress` w wersji 1 (`legatto-egress`) i `${feature:getresponse}` w szablonach env (`legatto-secrets`) — zainstalowane wydanie do czasu następnego i cel wycofania. Do usunięcia, gdy żadne biuro nie przechowuje wydania 0.1.x.
   - v3 (kryptografia post-kwantowa, czyste przejście bez okresu dwóch formatów): drugi podpis ML-DSA-65 dokumentów wydań (`legatto_signature.pq`, kotwica `legatto_paths.pq_signers`, zmienna biura `legatto_update_pq_signers_src`, §4.7); koperta formularza `LGF2` (`legatto_forms_envelope`; X-Wing + podpis hybrydowy HS1 Ed25519 ‖ ML-DSA-65; credentials `legatto-form-key` i `legatto-selftest-key` zamiast `legatto-form-x25519` i `legatto-selftest-ed25519`); `age` ≥ 1.3 z przypiętej binarki (`legatto_paths.age`, `age_keygen`), odbiorcy czarnej skrzynki tylko `age1pq1…`; TLS 1.3 tylko z `legatto_tls_curves`; sshd KEX z `legatto_sshd_kex_preferred`. Wydania od tej zmiany mają `min_contract_version: 3`.
5. **Narzędzia hosta** (updater, office-console, executor, break-glass, audyt, polityka ACL, egress, monitoring, pakiet odzyskiwania): Python 3.12, tylko biblioteka standardowa Ubuntu 24.04. Hasła: `hashlib.scrypt`. TOTP: RFC 6238 na `hmac` (SHA-1, 6 cyfr, krok 30 s, okno ±1 krok). Wyjątki:
   - `legatto-policy` renderuje `headscale/acl.hujson.j2` przez `python3-jinja2` z Ubuntu main, wyłącznie w `jinja2.sandbox.SandboxedEnvironment` z `StrictUndefined`; żadne inne narzędzie nie importuje jinja2;
   - `legatto-recovery-pack` woła `qrencode` z APT noble universe (kody QR karty). Działa tylko lokalnie na danych serwera, bez wejścia z sieci; universe nie ma gwarantowanych poprawek bezpieczeństwa bez Ubuntu Pro — ryzyko zaakceptowane z tego powodu;
   - `age` i `age-keygen` (`legatto-recovery-pack`: `age -p`; `legatto-export`: `age -p` i efemeryczny odbiorca `age1pq1…` zrzutu bazy; `legatto-lockdown`: `age -R`/`-i`) to wyłącznie przypięta binarka `legatto_host_binaries.age` z `versions.yml` (≥ 1.3: odbiorcy hybrydowi ML-KEM-768 + X25519), instalowana przez Ansible do `legatto_paths.age` i `legatto_paths.age_keygen`; narzędzia wołają ją po pełnej ścieżce. Pakietu `age` z APT (1.1.x, bez PQ) na serwerze nie ma. Nie przychodzi wydaniem, bo root wykonuje ją na danych, których wydanie nie może dotknąć;
   - weryfikacja ML-DSA-65 (podpis PQ wydań §4.7, połowa ML-DSA podpisu HS1 koperty formularza) przez własny moduł w czystym Pythonie `legatto_pq.py` w `legatto_paths.lib_pq` (instaluje rola `base`; systemowy OpenSSL 3.0 nie ma ML-DSA). API: `public_key(seed: bytes) -> bytes` (seed 32 B → klucz publiczny 1952 B, ValueError dla innej długości), `verify(pk, msg, sig, ctx=b"") -> bool` (czyste ML-DSA-65 wg FIPS 204, `len(ctx)` ≤ 255, nigdy nie rzuca). Python ≥ 3.9, tylko stdlib.
6. **Bez sekretów w repo i w logach.** CLI nigdy nie drukuje sekretu na stdout/stderr (wyjątki są wymienione przy poleceniach w §4.6).
7. **Bez zaślepek.** Każdy plik w repozytorium działa.

## 3. Stałe wspólne (skrót)

Pełne wartości: `contract.yml`. Najważniejsze rozstrzygnięcia:

- **Nazwy hostów:** `vpn.<domena>` — Headscale, jedyny publiczny rekord serwera; `app.<domena>` — CRM; `admin.app.<domena>` — panel i funkcje wrażliwe; `<domena>` — strona posła (Pages, konto CF biura). `app` i `admin.app` istnieją tylko w Headscale `extra_records`. MagicDNS: `tn.<domena>`. Certyfikat DNS-01 (lego, token Cloudflare ograniczony do strefy biura): `app.<domena>` + `*.app.<domena>`. CAA: `vpn.` tylko `tls-alpn-01`, `app.` tylko `dns-01`.
- **Tailnet:** prefiksy `100.64.0.0/10` i `fd7a:115c:a1e0::/48`, przydział sekwencyjny. CRM słucha na `legatto_ts_ip4:443`, admin na `[legatto_ts_ip6]:443`, SSH na `legatto_ts_ip4:22`. Adresy serwera zawsze z `tailscale ip -4/-6`.
- **Porty publiczne:** tylko `443/tcp` (Headscale), `3478/udp` (STUN), `41641/udp` (WireGuard).
- **Proxy egress:** host — Smokescreen na `127.0.0.1:4750`, dostęp tylko dla `legatto_egress_host_proxy_clients`; kontenery — Smokescreen per rola (`app`, `auth`, `functions`, `intake`, `publish`) na porcie 4750 pod nazwą usługi `egress-<rola>` (`legatto_egress_container_proxies`).
- **Sieci Dockera:** `legatto-host` (`br-legatto`, `172.30.0.0/24`, db `.2`, app `.10`, api-gw `.11`, czarna dziura DNS `.53`), `legatto-int` (`internal`), `legatto-egress-ext` (`172.30.255.0/24`, tylko proxy), `legatto-egress-<rola>` (`internal`). Projekt compose: `legatto`.
- **Użytkownicy:** `v-<imię>` w `legatto-ops`; `recovery` (tylko konsola VPS); `legatto-console`, `legatto-mon`, `legatto-acme`, `smokescreen`, `caddy`; grupy `legatto-status` i `legatto-audit` do odczytu statusów i audytu. Rola `base` (net, pierwsza w bootstrapie) tworzy grupy `legatto-ops`, `legatto-console`, `legatto-status`, `legatto-audit` oraz konta `recovery` i `v-*`. Konta usług tworzy rola właściciela z grupami wg `legatto_users`: `legatto-console` — `office_console`, `legatto-mon` — `monitoring`, `legatto-acme` i `caddy` — `proxy`, `smokescreen` — `egress`.
- **Ścieżki:** `/opt/legatto` (kod, wydania, binaria), `/etc/legatto` (konfiguracja tylko z Ansible, `secrets/` 0700), `/var/lib/legatto` (stan), `/var/log/legatto/audit.log`, `/run/legatto` (tmpfs: env, klucz PII, gniazdo konsoli), `/var/backups/legatto/pg` (lokalny `pg_dump`). Katalogi bazowe tworzy wyłącznie rola `base` i inne role nie zmieniają ich trybu: `/opt/legatto` i `/opt/legatto/sbin` 0755, `/etc/legatto` 0755, `/etc/legatto/secrets` 0700, `/var/lib/legatto` 0755, `/var/lib/legatto/status` 0750 `root:legatto-status`, `/var/log/legatto` 0750 `root:legatto-audit`, `/run/legatto` 0755 (tmpfiles.d). Podkatalogi tworzą role ich właścicieli.
- **Kryptografia transportu:** Caddy (CRM, admin) tylko TLS 1.3 z wymianą kluczy z `legatto_tls_curves` (`x25519mlkem768`, bez klasycznego wariantu). sshd `KexAlgorithms` = `legatto_sshd_kex_preferred` w tej kolejności, ograniczone do nazw z `ssh -Q kex` serwera (Ubuntu 24.04, OpenSSH 9.6: tylko `sntrup761x25519-sha512`); maszyna dostawcy oferuje tę samą listę. Tailscale ≥ 1.106 na serwerze (`versions.yml`): hybryda ML-KEM-768 w WireGuard, gdy klient też ma ≥ 1.106.
- **Kanały:** `canary|early|stable`. **Typy wydań:** `security|feature`.

## 4. Interfejsy

### 4.1 `/etc/legatto/office.env`

Pisze: rola `base` (net) w oknie break-glass. Czytają: updater (renderowanie szablonów paczki), `legatto-secrets`, `legatto-policy`, narzędzia hosta.

Format: `KLUCZ=wartość`, jedna para na linię, bez cudzysłowów, bez rozwijania zmiennych, bez sekretów, 0644 root. Klucze: `legatto_office_env` w `contract.yml` (`LEGATTO_CONTRACT_VERSION`, `LEGATTO_SLUG`, `LEGATTO_ENV`, `LEGATTO_OFFICE_TITLE`, `LEGATTO_OFFICE_DOMAIN`, `LEGATTO_HOST_{SITE,VPN,CRM,ADMIN}`, `LEGATTO_TS_IP4`, `LEGATTO_TS_IP6`, `LEGATTO_PUBLIC_IPV4`, `LEGATTO_TZ`). Szablony w paczce używają wyłącznie placeholderów `${LEGATTO_*}`; updater odrzuca szablon z placeholderem spoza tej listy.

### 4.2 Log audytu (JSONL, łańcuch hashy)

Plik `/var/log/legatto/audit.log`, `0640 root:legatto-audit`, `chattr +a`. **Jedyny zapisujący:** `legatto-audit append` (net), który trzyma `flock` na `audit.log.lock`. Nikt inny nie otwiera pliku do zapisu. `legatto-audit` oraz jednostki `legatto-audit-ssh` i `legatto-audit-verify` instaluje rola `base`, więc audyt działa od pierwszej roli bootstrapu; inne role mogą go wołać od razu.

Wpis (jedna linia JSON, UTF-8):

```json
{"seq":1042,"ts":"2026-11-21T10:02:11Z","host":"<slug>","cat":"update","event":"update.installed",
 "actor":{"kind":"system","id":"legatto-update"},"node":null,
 "params":{"version":"1.5.0","manifest_sha256":"…"},"prev":"<hash wpisu 1041>","hash":"<sha256 hex>"}
```

- `seq` rośnie o 1 od 1; `prev` pierwszego wpisu = 64 zera (`legatto_audit.genesis_prev`).
- `hash = sha256(canonical(wpis bez pola "hash"))`, gdzie `canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`. `prev` jest wewnątrz haszowanego obiektu.
- `actor.kind`: `office-admin` (login konsoli, `node` = nazwa węzła z `tailscale whois`), `vendor` (konto `v-*`), `system` (`id` = nazwa narzędzia), `bootstrap`.
- `params`: tylko dane techniczne. Bez treści spraw, nazwisk wyborców, e-maili, haseł, kodów TOTP i kluczy pre-auth. `reason` okna break-glass jest dozwolony (tekst wpisany przez admina biura).
- Kategorie (`cat` = prefiks `event` do pierwszej kropki): `legatto_audit.categories`. Zdarzenia obowiązkowe:
  - net: `breakglass.enable|disable|shorten|expire|error|drift`, `ssh.login|logout|fail`, `sudo.command`, `admin.http`, `fw.apply|confirm|rollback`, `device.enroll|revoke`, `device.unreachable` (`legatto-tailnet probe`, tylko przy zmianie zbioru `alarm`: `alarm`, `added`, `cleared`, `online`; best effort), `ansible.check|apply` (wpisy wywołuje playbook przez `legatto-audit append`);
  - updater: `update.fetched|verified|rejected|pending|approved|declined|installing|installed|rolled_back|rollback_failed|stale|clock_jump|autosecurity|attested|installed_yanked` (`installed_yanked` raz na zmianę stanu: zainstalowane wydanie zostało wycofane w indeksie);
  - console (pisze executor; konsola nie pisze audytu): `console.request`, `console.login`, `console.login_failed`, `console.contacts.set` (typ żądania w spoolu to `contacts.set`), `console.user.{add,remove,reset_totp,password,setup,setup_code,emergency_rotate}`, `console.recovery.{confirm,reset}`, `console.crm.first_account` (typ `crm.first_account`; `mode`, `role`, `crm_user_id` — bez adresu e-mail i linku);
  - egress: `egress.applied|widening_held|denied|features_migrated` (`denied` zbiorczo, liczniki — bez nazw hostów spoza allowlisty; `features_migrated` — jednorazowa konwersja `features.json` 1 → 2, z aktywnymi funkcjami i dostawcami);
  - ops: `backup.pgdump`, `backup.restore_test`, `backup.recovery_pack`, `backup.export` (`params.result` ∈ `start|ready|failed`, `id`; przy `ready` także `file`, `bytes`, `sha256`, `storage_files`, `duration_s`; przy `failed` — `error`; nigdy hasło);
  - lockdown (`legatto-lockdown`; audyt nie blokuje działania ochronnego — wpis po fakcie, best effort): `lockdown.enable` (`reason`, `sessions_revoked`, `breakglass_closed`, `policy_ok`), `lockdown.disable` (`reason`, `since`, `policy_ok`), `lockdown.blackbox` (`reason`, `office`, `previous_mode`), `lockdown.sealed` (`file`, `bytes`, `sha256`, `members`), `lockdown.seal_failed` (`error`, `file`), `lockdown.unseal` (`file`, `sha256`, `files`, `policy_ok`);
  - publicsite: `intake.quarantine`, `publish.deployed|failed`, `publish.worker_deployed|worker_failed|drift`.
- `legatto-audit-verify.timer` (co 5 min) uruchamia `legatto-audit verify` i odświeża `status/audit.json`. Kursory journald czytników (`legatto-audit-ssh`, `admin.http`): `/var/lib/legatto/audit/` (0700 root).
- Hasło konta `recovery` powstaje na serwerze przy instalacji do `/etc/legatto/secrets/recovery-password` (0400 root); czyta je tylko `legatto-recovery-pack`.
- `legatto-audit` CLI:
  - `append --cat C --event E --actor JSON [--node N] --params JSON` → stdout `{"seq":…,"hash":"…"}`;
  - `verify [--from SEQ] [--json]` → sprawdza cały łańcuch;
  - `head [--json]` → `{"seq":…,"hash":"…"}`; to samo trafia do `status/audit.json`.
  - Kody wyjścia: 0 OK, 2 błędne argumenty, 3 blokada zajęta po 10 s, 30 łańcuch uszkodzony (`verify`), 1 inny błąd.

### 4.3 Spool: office-console → executor

Panel działa jako `legatto-console` bez uprawnień, na gnieździe `/run/legatto/office-console.sock` tworzonym przez `legatto-console.socket` (root, `0660 root:caddy`). Każda akcja zmieniająca stan to plik żądania wykonywany przez `legatto-console-exec` (root, tor console), uruchamiany jednostką `legatto-console-exec.path` (`DirectoryNotEmpty=` na `incoming/`) → `legatto-console-exec.service`. `legatto-console-exec-maint.timer` co minutę wykonuje `prune` i `snapshot`.

Stan konsoli (pisze tylko executor, konsola czyta): `/var/lib/legatto/console/users.json` (rejestr użytkowników i hashe `hashlib.scrypt`, `0640 root:legatto-console`), `/var/lib/legatto/console/snapshot.json` (węzły tailnetu z `legatto-tailnet nodes --json`, lista personelu i sekcja `crm` z `legatto-stack crm-accounts --json`: `configured` i nieaktywowane pierwsze konta `pending[{email, role}]`; po `configured: true` executor nie pyta już bazy), `/var/lib/legatto/console/onboarding.json` (koniec pierwszej konfiguracji; do tego czasu panel prowadzi przez przewodnik `/console/start/…`), `/var/lib/legatto/console/recovery.json` (pakiet odzyskiwania: `state` `generated|confirmed`, `sha256`, kto i kiedy), `/var/lib/legatto/office/contacts.json` (kontakty incydentów: UODO, IOD; czyta też `legatto-recovery-pack`).

Sesja panelu kończy się po 5 minutach bez aktywności (skrypt strony wylogowuje i przeładowuje do logowania; serwer kasuje sesję po 5 min 30 s bez żądań, a strona przy aktywności odpytuje `GET /console/ping` co najwyżej co 30 s). W trybie czarnej skrzynki (`status/lockdown.json`, `mode: blackbox`) panel odpowiada 503 z informacją, kończy wszystkie sesje, a executor odrzuca każde żądanie (`blackbox`) przed sprawdzeniem TOTP.

Katalogi (`legatto_paths.requests_*`):

| Katalog | Prawa | Kto |
|---|---|---|
| `incoming/` | `0730 root:legatto-console` | konsola zapisuje `<id>.json.tmp`, potem `rename` na `<id>.json` |
| `processing/` | `0700 root:root` | executor przenosi tu plik przed walidacją |
| `results/` | `0750 root:legatto-console`, pliki `0640` | executor zapisuje wynik; konsola tylko czyta |
| `archive/` | `0700 root:root` | żądanie po przetworzeniu, bez pola `auth` (retencja 30 dni) |

Żądanie (`legatto_requests.version: 1`, maks. 8192 B):

```json
{"v":1,"id":"01JDQ4Z6M3X8Y2K7T5R9W0A1BC","type":"update.approve",
 "ts":"2026-11-21T10:02:11Z",
 "actor":{"user":"szef-biura","ip":"fd7a:115c:a1e0::5"},
 "auth":{"method":"local-totp","totp":"493021"},
 "params":{"release":"1.5.0","manifest_sha256":"4b1e…","not_before":"2026-11-22T22:00:00Z"}}
```

Executor odrzuca żądanie (wynik `rejected`), gdy: plik > 8192 B albo nie jest JSON; `v` ≠ 1; `id` nie jest ULID albo ≠ nazwa pliku albo już był; `|now − ts| > 120 s`; `type` spoza listy; `params` niezgodne z tabelą niżej; użytkownik nie istnieje lub jest wyłączony; TOTP nie pasuje albo krok czasu ≤ ostatniego przyjętego (`/var/lib/legatto/console-auth/<user>.step`, anty-replay). Seed TOTP: `/etc/legatto/secrets/console-totp/<user>` (0400 root) — konsola go nie zna. `actor.node` uzupełnia executor z `tailscale whois --json <ip>`.

Typy (`legatto_requests.types`) i parametry:

| Typ | `params` | Wykonanie |
|---|---|---|
| `breakglass.enable` | `hours` 1–8, `reason` 10–500 znaków, czysty tekst | `legatto-breakglass enable` |
| `breakglass.disable` | `reason` 0–500 | `legatto-breakglass disable` |
| `update.approve` | `release`, `manifest_sha256`, opcjonalnie `not_before` (UTC) albo `install_now: true` („Zainstaluj teraz”; wyklucza `not_before`) | `legatto-update approve` (`install_now` → `--install-now`: pomija tylko okno instalacji, nigdy opóźnienia kanału liczone od first-seen, promocji, atestacji ani zgody na poszerzenie egress; updater sam uruchamia `run` w tle, wynik nie czeka na instalację) |
| `update.reject` | `release`, `manifest_sha256`, `reason` 0–500 | `legatto-update reject` |
| `update.rollback` | opcjonalnie `to` (semver) | `legatto-update rollback` |
| `update.autosecurity` | `enabled` bool | `legatto-update autosecurity` |
| `device.enroll` | `kind` `staff`\|`office-device`, `login` (dla `staff`) | `legatto-tailnet enroll` → wynik z jednorazowym kluczem pre-auth (TTL 30 min) |
| `device.revoke` | `node_id` | `legatto-tailnet revoke` |
| `staff.set` | `staff`: lista loginów `^[a-z][a-z0-9.-]{1,40}$` | `legatto-tailnet staff-set` + `legatto-policy apply` |
| `features.set` | `feature` ∈ `legatto_feature_names`, `enabled` bool, `ics_hosts` (dla `ics`), `<feature>_providers` (dla funkcji z `legatto_feature_providers`: lista dostawców z katalogu; włączenie wymaga co najmniej jednego — zgoda na ruch wychodzący jest per dostawca) | zapis `features.json` + `legatto-egress apply` |
| `recovery.generate` | — | `legatto-recovery-pack generate` |
| `console.user.add` | `login`, `display_name` | nowy seed TOTP; wynik z URI `otpauth://` |
| `console.user.remove` | `login` (nie ostatni aktywny) | |
| `console.user.reset_totp` | `login` | nowy seed; wynik z URI |
| `console.user.password` | `login`, `scrypt`: `scrypt$<n>$<r>$<p>$<salt_b64>$<hash_b64>` (executor wymaga n ≥ 2^15, r = 8, p = 1, sól ≥ 16 B, hash 64 B) | zapis do `users.json` |
| `console.login` | — | weryfikacja TOTP z anty-replay; audyt `console.login` albo `console.login_failed`; hasło sprawdza konsola z `users.json` przed złożeniem żądania |
| `contacts.set` | `uodo{…}`, `iod{…}` — pola tekstowe (nazwa, e-mail, telefon, ≤ 200 znaków każde) | zapis `contacts.json` |
| `console.setup` | `login`, `display_name`, `scrypt` (jak `console.user.password`); `auth` = `{"method":"setup-code","code":"…"}` zamiast TOTP | pierwsze konto panelu (przy przekazaniu serwera biuru). Executor przyjmuje tylko, gdy: nie ma żadnego aktywnego konta poza awaryjnym; istnieje niewykorzystany kod `setup-code` młodszy niż 24 h (porównanie z hashem scrypt, `hmac.compare_digest`); `actor.node` z `tailscale whois` ma tag `tag:office-device` (węzeł dostawcy w oknie break-glass nie może założyć konta); `login` ≠ `awaryjny`. Po użyciu kod jest kasowany. Wynik `sensitive` z URI `otpauth://`; audyt `console.user.setup` |
| `console.onboarding` | — | zapis `console/onboarding.json` (koniec przewodnika pierwszej konfiguracji; panel wymaga wcześniej zapisanych kontaktów incydentów) |
| `recovery.confirm` | `sha256` pakietu z ostatniego `recovery.generate` | biuro potwierdza zapisanie pakietu: `recovery.json` → `confirmed`, natychmiastowe usunięcie plików pakietu i wyniku z hasłem; audyt `console.recovery.confirm`. Potem `recovery.generate` jest odrzucany (`recovery_confirmed`) — pakiet jest jednorazowy; nowy odblokowuje tylko dostawca (`legatto-console-exec recovery-reset`, okno break-glass, audyt `console.recovery.reset`) |
| `lockdown.enable` | `reason` 10–500 znaków | `legatto-lockdown enable` (blokada tymczasowa) |
| `lockdown.disable` | `reason` 0–500 | `legatto-lockdown disable` |
| `lockdown.blackbox` | `office` (= `LEGATTO_SLUG`, potwierdzenie wpisane przez admina), `reason` 10–500 | `legatto-lockdown blackbox`; executor porównuje `office` z `office.env` przed wywołaniem narzędzia |
| `export.start` | — | `legatto-export start --id <id żądania>`; panel pokazuje postęp i wynik z `export/<id>/result.json` tylko sesji, która złożyła żądanie |
| `crm.first_account` | `email` (małe litery, ≤ 254), `full_name` 2–200 znaków, czysty tekst | pierwsze konto CRM (rola `posel`, aktywne, bez biura): `legatto-stack crm-first-account --email=… --name=… --json` → w kontenerze `app` `first-posel.mjs --delivery=link` aplikacji (GoTrue admin API: konto bez hasła, profil i audyt `user.create` jak `admin-create-user`; link zaproszenia generowany bez wysyłki e-mail). Tylko dopóki żaden profil `posel`/`administrator` nie ma `password_set`; ten sam adres nieaktywowanego konta dostaje nowy link (wymaga aplikacji ≥ 0.2.1), inny adres jest odrzucany (`crm_pending_other`). Wynik `sensitive` z jednorazowym linkiem do ustawienia hasła (nigdy w logu, audycie ani archiwum); hasło zna tylko Poseł, aplikacja wymusza potem 2FA. Audyt `console.crm.first_account` (`mode` `created`\|`reissued`, `role`, `crm_user_id`; bez adresu e-mail). Kody: `crm_configured`, `crm_pending_other`, `email_taken`, `reissue_unsupported` |

Konto awaryjne `awaryjny` (`legatto_requests.console_emergency_login`; poświadczenia tylko w pakiecie odzyskiwania) jest zarezerwowane: `console.user.add|remove|password|reset_totp` i `console.setup` go odrzucają; nie liczy się jako „aktywne konto” dla `console.setup`.

Wynik `results/<id>.json`:

```json
{"v":1,"id":"01JDQ4Z6M3X8Y2K7T5R9W0A1BC","type":"update.approve","status":"ok",
 "code":"approved","message":"Wydanie 1.5.0 zatwierdzone; instalacja w oknie 22:00–05:00.",
 "ts":"2026-11-21T10:02:12Z","audit_seq":1043,"data":{},"sensitive":false}
```

`status`: `ok|rejected|error`; `code`: krótki identyfikator maszynowy; `message`: po polsku, dla admina. Wynik z `sensitive: true` (klucz pre-auth, URI TOTP, hasło pakietu odzyskiwania) executor usuwa po 10 minutach. Każde przetworzone żądanie daje wpis audytu `console.request` (bez `auth`).

### 4.4 Pliki statusu JSON

Katalog `/var/lib/legatto/status/` (`0750 root:legatto-status`), pliki `<nazwa>.json` (`0640 root:legatto-status`), zapis atomowy (plik tymczasowy w tym samym katalogu, `fsync`, `rename`). Czytają: `legatto-health` (monitoring) i konsola. Wspólna koperta: `{"v":1,"component":"<nazwa>","ts":"<UTC>","ok":true|false, …}`. Czas zawsze `YYYY-MM-DDTHH:MM:SSZ`.

| Plik | Pisze (tor) | Pola poza kopertą |
|---|---|---|
| `update.json` | updater | `installed{version,sequence,manifest_sha256,installed_at}`, `channel`, `sig` (`ok\|bad\|none`), `sig_pq` (`ok\|bad\|none`; `ok` = dokumenty sprawdzone w ostatniej ocenie — indeks, KRL, manifesty, promocje — miały ważny sshsig **i** ważny `.pqsig` wymaganych principali (§4.7); `bad` = dokument odrzucony z powodu podpisu ML-DSA-65: brak, nieważny albo brak klucza principala w `pq_signers`; `none` = żaden dokument nie doszedł do tego sprawdzenia, np. brak indeksu albo zły już sshsig), `upd` (enum jak w payloadzie §4.5; `yanked` = zweryfikowany indeks oznacza zainstalowane wydanie jako wycofane — bez automatycznego rollbacku, serwer czeka na nowsze wydanie albo decyzję admina), `yanked` (bool), `yanked_reason` (tekst z podpisanego indeksu, jedna linia ≤ 500 znaków, `null` gdy nie dotyczy; nigdy nie trafia do centrali monitoringu), `auto_security{policy,admin_optout}`, `last_check{ts,ok_ts,ok,index_sequence,index_expires}` (`ts` — ostatnia próba, `ok_ts` — ostatni udany fetch+verify indeksu; z niego liczony `chk_age`), `pending[]{version,sequence,type,manifest_sha256,state,earliest_install_at,egress_widening,changelog_url}`; `state` ∈ `waiting-promotion\|waiting-delay\|waiting-approval\|waiting-window\|blocked-baseline\|ready\|rejected\|expired` |
| `breakglass.json` | net | `active`, `window_id`, `actor`, `reason`, `started_at`, `expires_at` |
| `lockdown.json` | ops | `mode` (`normal\|lockdown\|blackbox`), `since`, `actor`, `reason` (`null` w `normal`), `blackbox_available` (plik odbiorców `legatto_paths.lockdown_recipients` istnieje i ma wyłącznie poprawne `age1pq1…`, a przypięte `age` je przyjmuje), `blackbox` (`null` albo `{state: sealing\|sealed\|failed, started_at, sealed_at, file, bytes, sha256, error}`); `ok` = `mode` = `normal`. Pisze `legatto-lockdown` przy każdej zmianie i przy `status`; źródłem prawdy jest `/var/lib/legatto/lockdown/state.json` |
| `audit.json` | net | `seq`, `head`, `verified_at`, `chain_ok` |
| `tls.json` | platform | `not_after`, `days_left`, `last_renew_at`, `state` (`ok\|fail`) |
| `egress.json` | egress | `mode` (`observe\|enforce`), `release`, `denied_5m`, `last_apply_at` |
| `backup.json` | ops | `pgdump{state,last_ok_at,last_run_at,bytes,sha256}`, `hetzner_window` (okno z inwentarza — znacznik, że Owner projektu Hetzner włączył backup) |
| `restore-test.json` | ops | `state` (`ok\|fail\|none`), `mode` (`local\|hetzner`), `last_run_at`, `hetzner_last_ok_at`, `duration_s`, `checks{<nazwa>:bool}` |
| `export.json` | ops | `state` (`idle\|running\|ready\|failed`), `id`, `started_at`, `finished_at`, `bytes` — najnowszy eksport z `/var/lib/legatto/export/`; `ok` = `state` ≠ `failed`; nigdy hasło |
| `health.json` | ops | `status` (`up\|down`), `msg` (dokładnie to, co poszło do centrali monitoringu), `fields{…}` |
| `tailnet.json` | net | `online` (liczba węzłów `tag:office-device` online według Headscale), `reachable` (ile z nich odpowiedziało na ping TSMP przez WireGuard), `failing[]` (id węzłów bez odpowiedzi w tym przebiegu), `alarm[]` (id węzłów bez odpowiedzi w dwóch przebiegach z rzędu); bez nazw i adresów. `ok` = `alarm` pusty. Pisze `legatto-tailnet probe` (timer `legatto_units.tailnet_probe`, co 5 min); Headscale niedostępny → `online`/`reachable` = `null`, `alarm` z poprzedniego przebiegu |
| `intake.json` | publicsite | `last_ok_at`, `backlog`, `failed`, `quarantined` |
| `publish.json` | publicsite | `state`, `last_ok_at`, `deployment_id` |
| `worker.json` | publicsite | `state`, `release`, `version_id`, `deployed_at` |

Szczegóły oczekujących wydań (changelog, różnica allowlisty egress) updater zapisuje w `/var/lib/legatto/update/pending/<wersja>.json` (`0640 root:legatto-console`).

### 4.5 Payload monitoringu (Uptime Kuma push, bez PII)

`legatto-health` (ops) składa `msg` wyłącznie z kluczy `legatto_kuma_fields`; wartość niepasująca do wyrażenia zamieniana jest na `ERR`. Zbieranie działa jako root (`legatto-health collect` → `status/health.json`), wysyłka jako `legatto-mon` przez `127.0.0.1:4750` (`legatto-health push`) do centrali monitoringu dostawcy (`legatto_kuma_host`, protokół zgodny z Uptime Kuma push), token z credstore `legatto-kuma-push-token`.

| Klucz | Źródło | Wyrażenie |
|---|---|---|
| `v` | `update.json` | `^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$` |
| `ch` | `policy.json` | `^(canary\|early\|stable)$` |
| `sig` | `update.json` | `^(ok\|bad\|none)$` |
| `chk_age` | `update.json` | `^[0-9]{1,8}$` (sekundy) |
| `upd` | `update.json` | `^(ok\|pending\|waiting\|installing\|failed\|rb\|rej\|vuln\|stale\|yanked\|blocked-baseline\|optout)$` |
| `disk`, `ram` | system | `^[0-9]{1,3}$` (%) |
| `bk`, `bk_age` | `backup.json` | `^(ok\|fail\|run\|none)$`, `^[0-9]{1,5}h$` |
| `rt` | `restore-test.json` | `^(ok\|fail\|none)/[0-9]{1,4}d$` |
| `err` | journald (app, functions, prio 0–3, 5 min) | `^[0-9]{1,6}$` |
| `ct`, `ctbad` | docker | `^[0-9]{1,2}/[0-9]{1,2}$`, lista nazw tylko z `legatto_compose_services` |
| `bg` | `breakglass.json` | `^[01]$` |
| `aseq`, `ahead` | `audit.json` | `^[0-9]{1,9}$`, `^[0-9a-f]{16}$` (kotwica łańcucha) |
| `cert` | `tls.json` | `^[0-9]{1,3}$` |
| `egress`, `eg_deny` | `egress.json` | `^(observe\|enforce)$`, `^[0-9]{1,6}$` |
| `in_age`, `in_q`, `in_fail`, `pub_age` | `intake.json`, `publish.json` | `^[0-9]{1,7}$` |
| `lk` | `lockdown.json` | `^(n\|l\|b)$` (`normal`, `lockdown`, `blackbox`; inna wartość → `ERR`) |
| `tn`, `tn_bad` | `tailnet.json` | `^[0-9]{1,3}/[0-9]{1,3}$` (`reachable/online`), `^[0-9]{1,3}$` (liczba węzłów w `alarm`); plik starszy niż 15 min → `ERR` |

`status=down`, gdy: `sig=bad`; `upd` ∈ {`failed`,`rb`,`rej`,`vuln`,`stale`,`yanked`}; `chk_age` > 86400; kontener unhealthy; `bk_age` > 26 h; dysk > 90 %; `in_age` > 900; `cert` < 14; łańcuch audytu uszkodzony; `lk` ≠ `n` (blokada albo czarna skrzynka — to jest powiadomienie centrali; powód `lockdown` w `health.json`); `tn_bad` ≥ 1 (urządzenie biura online w Headscale, ale bez sesji WireGuard z serwerem w dwóch próbach z rzędu; powód `tailnet`). Urządzenia offline nie są sprawdzane i nigdy nie dają alarmu.

### 4.6 CLI narzędzi hosta

Wspólne zasady: `--json` → wynik na stdout jako jeden obiekt JSON; komunikaty dla ludzi na stderr; argument `--actor JSON` (obiekt `actor` jak w audycie) jest wymagany dla każdej komendy zmieniającej stan wywoływanej przez executor lub Ansible. Wspólne kody wyjścia: **0** OK / nic do zrobienia, **1** nieoczekiwany błąd, **2** błędne argumenty, **3** blokada zajęta (inna instancja), **4** niespełniony warunek wstępny (nie root, brak konfiguracji). Kody 10–49 są specyficzne dla narzędzia.

**`legatto-update`** (updater; root; `flock` na `/run/legatto/update.lock`):

| Podkomenda | Działanie |
|---|---|
| `run` | jednostka timera: fetch → verify → gate → instalacja, jeśli bramki otwarte; czekanie na bramkę to wynik 0 |
| `fetch` | pobranie indeksu, manifestów, atestacji, promocji i artefaktów do `downloads/`; zapis first-seen |
| `verify [--release V]` | reguły podpisów, hashy, anty-rollbacku, KRL, ważności indeksu |
| `status [--json]` | treść `update.json` (bez `--json` jedna linia `version=… channel=… sig=… sig_pq=… upd=… pending=N`) |
| `approve --release V --manifest-sha256 H [--not-before T \| --install-now] --actor J` | zgoda admina (feature lub poszerzenie egress). `--install-now` („zainstaluj teraz”, spool `install_now`): wydanie instaluje się poza `install_window`, gdy tylko pozwolą promocja i opóźnienie kanału (reguły 4–5 bez zmian); gdy jest już gotowe, updater od razu uruchamia `legatto-update.service` (`systemctl start --no-block`). Wyklucza `--not-before` (kod 2). W `pending/<v>.json` widać `approval.install_now` |
| `reject --release V --manifest-sha256 H [--reason R] --actor J` | odrzucenie przez admina |
| `rollback [--to V] --actor J` | powrót obrazów, konfiguracji i binariów; baza bez zmian. Przed jakąkolwiek zmianą sprawdza podpisy zachowanego manifestu (`.sig` i `.pqsig`); wydanie zachowane bez `.pqsig` (sprzed kontraktu 3) → kod 4 z komunikatem, powrót tylko ze snapshotu serwera |
| `autosecurity --enabled true\|false --actor J` | opt-out admina (nie może włączyć, gdy `policy.auto_security=false`) |
| `bootstrap [--bundle DIR] --actor J` | pierwsza instalacja (rola updater woła ją tylko przy `legatto_update_bootstrap: true` z playbooka bootstrap i tylko, gdy nie ma zainstalowanego wydania). Pobiera z `policy.update_base_url` przez proxy egress hosta najnowsze wydanie, które kanał biura może zainstalować, z tymi samymi regułami weryfikacji co `run` (podpisy, hashe, KRL, promocja kanału; bez czekania na opóźnienie, zgodę i okno — nic jeszcze nie działa). `--bundle DIR` (lustro w układzie `legatto_release_layout`, kopiowane przez rolę z `legatto_update_bootstrap_bundle`) updater przyjmuje tylko przy `policy.env = test` |
| `attest --release V --report FILE` | tylko serwer canary: z raportu `scripts/verify.sh --release` bierze `result`, `failed_checks` i sha256 pliku; zapisuje `/var/lib/legatto/update/attest/<v>/canary.json` + `canary.json.canary.sig` + kopię raportu `verify-report.json` (klucz `/etc/legatto/secrets/update-canary-ed25519`, tworzony przez rolę updater tylko przy `legatto_channel: canary`); audyt `update.attested`. Serwer niczego nie wysyła: na hosting wydań pliki przenosi dostawca narzędziem `attest-publish` (§4.7) |

Raport testów akceptacyjnych canary (`--report FILE` narzędzia weryfikacji dostawcy), JSON: `{"v":1,"office":"<slug>","release":"<V>","manifest_sha256":"…","result":"PASS"|"FAIL","failed_checks":["<id>",…],"checks":[{"id":"<id>","result":"PASS"|"FAIL"|"SKIP","detail":"…"}],"started_at":"<UTC>","finished_at":"<UTC>"}`. `id` pasuje do `^[a-z0-9][a-z0-9._-]{0,80}$` (jak `failed_checks` w atestacji); `detail` bez danych osobowych.

Kody: 10 weryfikacja odrzucona (podpis, hash, anty-rollback, KRL, schemat), 11 bramka zamknięta (promocja, opóźnienie, zgoda, okno), 12 preflight niespełniony (miejsce, baseline/kontrakt), 13 instalacja nieudana i wycofana, 14 wycofanie nieudane (krytyczne), 15 indeks wygasły lub cofnięty (`stale`), 16 skok zegara.

**`legatto-breakglass`** (net; root):

| Podkomenda | Działanie |
|---|---|
| `enable --hours N --reason T --actor J` | okno dla `group:vendor`: stan, polityka Headscale, sety nft z timeoutem, audyt |
| `disable [--reason T] --actor J` | zamknięcie: polityka normal, flush setów, zerwanie sesji, audyt, podsumowanie |
| `shorten --minutes N [--reason T] --actor J` | skrócenie otwartego okna: nowy koniec = min(`expires_at`, teraz + N min), N od `legatto_breakglass.shorten_min_minutes` (2) do 480; nigdy nie wydłuża (gdy teraz + N ≥ `expires_at` — wynik 0, `changed: false`, bez audytu). Aktualizuje stan, `breakglass.json` i timeout setów nft, audyt `breakglass.shorten` (`window_id`, `minutes`, `reason`, `expires_at_before`, `expires_at`); sesji nie zrywa — zamyka `reconcile`/timeout nft o nowej godzinie. `--json`: `window_id`, `expires_at_before`, `expires_at`, `changed`, `window_seconds`. Służy m.in. `scripts/verify.sh --close-by expire` |
| `reconcile [--sets-only]` | timer co minutę: wygaśnięcie, odświeżenie `vendor4/6`, naprawa dryfu |
| `status [--json]` | treść `breakglass.json` |
| `summary --window ID [--json]` | podsumowanie okna dla biura |

Kody: 20 okno już aktywne (enable) / nieaktywne (disable, shorten), 21 polityka lub sety nft (wpis `breakglass.error`): przy `enable` — asercja PacketFilter nieudana, okno otwarte (`policy_asserted: false`), albo polityki nie dało się zastosować, okno zamknięte od razu (`error: "policy could not be applied"`; `sets_cut` mówi, czy nft przyjął sety okna po zamknięciu albo ich flush); przy `disable`/wygaśnięciu — błąd setów nft lub polityki (`sets_cut` jak wyżej); przy `shorten` — nieudana aktualizacja setów nft, nowy koniec i tak obowiązuje w stanie i `reconcile`. 22 czarna skrzynka aktywna (`enable` odmawia).

Blokada (`legatto-lockdown`): każde `legatto-policy apply` wywołane przez `disable`, wygaśnięcie i `reconcile` instaluje wariant trybu blokady, więc zamknięcie okna nigdy nie przywraca polityki `normal` w trakcie blokady ani czarnej skrzynki. W czarnej skrzynce `reconcile` trzyma adresy `group:vendor` w setach `bg4/6` z timeoutem `legatto_lockdown.blackbox_ssh_window_seconds` (900 s, odświeżany co minutę) — zapora wpuszcza dostawcę bez okna break-glass, a polityka `blackbox` daje mu wyłącznie ssh:22. Gdy `reconcile` stanie, dostęp wygasa w jądrze po 15 min (fail closed; wtedy konsola VPS).

**`legatto-policy`** (net; root): `render`, `check`, `apply`, `assert [--expect normal|breakglass|lockdown|lockdown-breakglass|blackbox]`. Warianty (`/etc/legatto/policy/<wariant>.hujson`): `normal` (staff → crm, urządzenia biura → crm + admin), `breakglass` (+ `group:vendor` → ssh, admin), `lockdown` (CRM zamknięty dla wszystkich; urządzenia biura → admin), `lockdown-breakglass` (lockdown + okno dostawcy), `blackbox` (wyłącznie `group:vendor` → ssh; okno ignorowane). Aktywny wariant wynika z `/var/lib/legatto/lockdown/state.json` (brak pliku = `normal`; nieczytelny plik = kod 4, zainstalowana polityka zostaje) i stanu okna break-glass. `apply` sprawdza `headscale policy check` także dla wariantów, do których się wraca (bez okna, `normal`). Kody: 22 `headscale policy check` odrzucił politykę, 23 asercja PacketFilter nieudana.

**`legatto-tailnet`** (net; root): `enroll --kind staff|office-device [--login L] --json` (wynik zawiera klucz pre-auth — tylko do pliku wyniku executora), `revoke --node-id N`, `staff-set --file F`, `nodes --json`, `probe [--json]` (timer: `tailscale ping --tsmp -c 1 --timeout 5s` do każdego węzła `tag:office-device` online, do 3 prób; TSMP odpowiada tailscaled urządzenia, więc działa mimo że polityka nie pozwala `tag:server` otwierać połączeń; stan poprzedniego przebiegu w `legatto_paths.tailnet/probe.json`; wynik = treść `tailnet.json` §4.4). Kod 24: login lub węzeł nie istnieje.

**`legatto-fw-apply NEW` / `legatto-fw-confirm NEW` / `legatto-fw-rollback`** (net; root): bezpieczna podmiana reguł z rollbackiem po 120 s (`legatto_breakglass.fw_confirm_timeout_seconds`). Kod 25: `nft -c` odrzucił plik.

**`legatto-egress`** (egress; root):

| Podkomenda | Działanie |
|---|---|
| `render --release-dir D --out DIR` | ACL Smokescreen (host i role), `egress.nft` z danych paczki, `features.json` i `pinned.json`. Funkcja z `legatto_feature_providers` otwiera tylko wpisy dostawców wybranych w `features.json` |
| `check --dir DIR` | `nft -c`, walidacja ACL |
| `diff --from D1 --to D2 --json` | różnica skutecznej allowlisty; wynik `{"widening":bool,"added":[…],"removed":[…]}` |
| `apply --release-dir D` | render + check + atomowa podmiana + restart proxy |
| `selftest [--json]` | testy E1–E10 (część health checku wydania) |
| `status [--json] [--write]` | `--write`: `status/egress.json` (`denied_5m` z journald) i zbiorczy wpis `egress.denied`; uruchamia `legatto-egress-status.timer` co minutę |
| `validate-data (--egress-json F \| --base F --features F)` | walidacja danych allowlisty przed złożeniem paczki (używa `release/build.sh`); wejście tylko JSON (`--egress-json`: manifest albo sam obiekt `egress`); YAML z `bundle/egress/` konwertuje CI (`yq`) — serwer nie ma parsera YAML |

`apply` przyjmuje opcjonalny `--actor J` (zmiana z panelu: `features.set`). `pinned.json` nie jest w paczce: renderuje go rola `egress` z `legatto_egress_pinned`.

`migrate-features [--check] [--actor J] [--json]` (root): konwersja `features.json` z formatu 1 (kontrakt 1) do 2 pod blokadą egress, bez utraty zgody: `getresponse` → `newsletter` z `newsletter_providers: ["getresponse"]`, gdy było włączone; włączone `ai` dostaje `ai_providers: ["anthropic"]` (dotychczasowy zasięg). Plik w formacie 2 i brak pliku — bez zmian. Wynik `{"migrated":bool,…}`; audyt `egress.features_migrated`. Woła rola `egress` po instalacji narzędzia, przed `apply`.

`features.json` (`legatto_paths.features`, `0640 root:legatto-console`; pisze executor konsoli, startowy plik rola `egress`): `{"v":2,"updated_at":"<UTC>","features":{<legatto_feature_names>: bool},"ics_hosts":[…],"ai_providers":[…],"newsletter_providers":[…]}` (`<feature>_providers` dla każdej funkcji z `legatto_feature_providers`, nazwy z katalogu). Szablony env w paczce dostają `${feature:<nazwa>}`, `${feature_bool:<nazwa>}`, `${features:ics_hosts}` i `${features:<feature>_providers}` (lista po przecinku; pusta przy wyłączonej funkcji).

Kody: 40 `diff` wykrył poszerzenie (updater wstrzymuje wydanie do zgody), 41 wydanie usuwa wpis z `pinned.json`, 42 walidacja nieudana, 43 `selftest` nieudany.

**`legatto-console-exec`** (console; root): `process [--once]`, `prune`, `snapshot`, `setup-code [--json]` (dostawca w oknie break-glass przy przekazaniu serwera biuru; drukuje jednorazowy kod ważny 24 h, na dysku tylko hash scrypt; świadomy wyjątek od §1 pkt 6, jak `legatto-tailnet enroll --json`; audyt `console.user.setup_code` bez kodu), `emergency-credentials --json` (wywołuje wyłącznie `legatto-recovery-pack generate`; rotuje hasło i seed TOTP konta `awaryjny` i drukuje je tylko do strumienia pakietu, nigdy do logu; audyt `console.user.emergency_rotate` bez wartości), `recovery-reset [--actor J]` (dostawca w oknie break-glass, gdy biuro zgłosi utratę lub wyciek potwierdzonego pakietu: kasuje `console/recovery.json`, więc biuro może wygenerować nowy pakiet — nowy pakiet unieważnia konto awaryjne starego; audyt `console.recovery.reset`). Kod 50: co najmniej jedno żądanie odrzucone (nie błąd jednostki — jednostka kończy się 0).

**`legatto-secrets`** (platform; root): `init` (tworzy brakujące sekrety w `/etc/legatto/secrets`, nigdy nie nadpisuje), `check --json` (prawa i obecność, bez wartości).

**`legatto-stack`** (platform; root) — podkomendy CRM dla executora konsoli: `crm-accounts --json` (`docker exec -i supabase-db psql` jako `supabase_admin`: `{"configured": bool, "accounts": N, "pending": [{"id","email","role"}]}` — `configured`, gdy profil `posel` albo `administrator` ma `password_set`), `crm-first-account --email=E --name=N [--json]` (`crm.first_account`; `docker compose exec app /nodejs/bin/node /app/server/first-posel.mjs --email=… --name=… --delivery=link`, link tylko na stdout). Kody: 20 CRM ma już Posła/Administratora z hasłem, 21 inne pierwsze konto czeka na aktywację (`pending` na stdout), 22 adres zajęty przez inne konto, 23 zainstalowana aplikacja nie wydaje nowego linku (< 0.2.1), 4 baza albo kontener `app` niedostępne.

**`legatto-health`** (ops): `collect` (root), `push` (`legatto-mon`), `--dry-run` drukuje payload monitoringu (dowód „bez PII” dla verify). **`legatto-pgdump run`** (ops; root): `pg_dump -Fc` do `/var/backups/legatto/pg/`, rotacja, `backup.json`; uruchamiany `legatto_pgdump_lead_minutes` przed oknem backupu Hetzner. **`legatto-restore-test run [--report FILE]`** (ops; root): odtworzenie ostatniego dumpu do jednorazowego `supabase/postgres` w sieci `internal`, asercje, `restore-test.json`. **`legatto-recovery-pack generate|verify FILE`** (ops; root).

**`legatto-export`** (ops; root; pełny eksport serwera dla biura — cała baza i pliki Storage pod hasłem z 10 słów; katalog `legatto_paths.export` = `/var/lib/legatto/export/` `0750 root:legatto-console`, w nim `<ID>/` `0750 root:legatto-console`, `ID` = ULID żądania konsoli):

| Podkomenda | Działanie |
|---|---|
| `start --id ID --actor J [--json]` | executor (`export.start`): odmowa przy trybie czarnej skrzynki (`status/lockdown.json`, `mode: blackbox`; brak lub uszkodzony plik = brak blokady), przy trwającym eksporcie, gdy kontener `supabase-db` nie działa albo brakuje miejsca (szacunek: 2 × `pg_database_size` + rozmiar wolumenu Storage + 512 MiB). Zapisuje `<ID>/result.json` `{"v":1,"id":ID,"state":"running","started_at":…}`, `export.json`, audyt `backup.export` (`start`) i uruchamia `systemctl start --no-block legatto-export@<ID>.service`. `--json`: `{"id":ID,"state":"running","message":"…"}`; przy odmowie `{"id":ID,"error":"running\|blackbox\|db_not_running\|no_space\|precondition\|bad_args\|busy\|internal","message":"…"}` |
| `run --id ID [--json]` | tylko z `legatto-export@ID.service`: `pg_dump --format=custom` całej bazy `postgres` i `pg_dumpall --globals-only` przez `docker exec supabase-db`, pliki wolumenu `legatto_storage-data` (czytane jako root z `docker volume inspect` → `Mountpoint`, bez dowiązań symbolicznych; atrybuty `user.*` jako nagłówki PAX `SCHILY.xattr.*`), `README.txt` (po polsku: otwarcie, zawartość, odtworzenie z dostawcą), `manifest.json` (`files[]{name,bytes,sha256}`). Jeden nieskompresowany strumień tar trafia wprost do `age -p` (hasło: 10 słów z listy EFF, jak w `legatto-recovery-pack`, przez prywatny pty); jawna treść nie dotyka dysku — zrzut bazy (rozmiar potrzebny w nagłówku tar) przechodzi przez dysk tylko zaszyfrowany do efemerycznego odbiorcy `age1pq1…` (`age-keygen -pq`), którego klucz istnieje wyłącznie w pamięci procesu. Archiwum jest raz odszyfrowywane hasłem i porównywane ze strumieniem. Wynik `<ID>/legatto-eksport-<slug>-<YYYY-MM-DD>.tar.age` (`0640 root:legatto-console`) i `<ID>/result.json` (`0640 root:legatto-console`): `{"v":1,"id":ID,"state":"ready","started_at":…,"finished_at":…,"file":"<nazwa>","bytes":N,"sha256":"…","password":"<10 słów>"}` albo `{"v":1,"id":ID,"state":"failed","started_at":…,"finished_at":…,"error":"<kod>","message":"…"}`, `error` ∈ `db_dump_failed\|storage_read_failed\|encrypt_failed\|verify_failed\|no_space\|timeout\|interrupted\|blackbox\|internal`. Po błędzie (także SIGTERM) w `<ID>/` zostaje tylko `result.json` |
| `prune [--json]` | `legatto-export-prune.timer` co minutę: usuwa `<ID>/`, których `finished_at` (dla katalogów bez poprawnego `result.json` — mtime katalogu) jest starsze niż `legatto_export_ttl_seconds` (600 s); eksport `running` bez żywego `run` starszy niż 120 s oznacza jako `failed`/`interrupted`; odświeża `export.json` (`idle`, gdy nic nie zostało) |

Hasło jest wyłącznie w `result.json` (świadomy wyjątek od §1 pkt 6: czyta je executor dla panelu); nigdy w stdout/stderr, logu, `export.json` ani audycie. Kody: 10 eksport nieudany (`result.json` `failed`), 20 trwa inny eksport, 21 tryb czarnej skrzynki; 2 także dla zajętego `ID`, 4 także dla braku działającego eksportu `ID` w `run`.

**`legatto-lockdown`** (ops; root; `flock` na `/run/legatto/lockdown.lock`; stan `legatto_paths.lockdown` = `/var/lib/legatto/lockdown/` `0700 root` ze `state.json` i szyfrogramem czarnej skrzynki; status `lockdown.json` §4.4):

| Podkomenda | Działanie |
|---|---|
| `status [--json]` | treść `lockdown.json` (root odświeża też plik statusu) |
| `enable --reason T --actor J [--json]` | executor (`lockdown.enable`): blokada tymczasowa. Powód 10–500 znaków (`legatto_lockdown`). Stan → `lockdown`, zamknięcie okna break-glass (`legatto-breakglass disable`), polityka `lockdown`, unieważnienie sesji CRM (`DELETE` z `auth.refresh_tokens` i `auth.sessions` przez `docker exec -i supabase-db psql`, SQL na stdin; baza niedostępna → `sessions_revoked: null`, blokada i tak działa). Usługi działają dalej. Wynik `{"mode":"lockdown","since":…,"sessions_revoked":N\|null,"breakglass_closed":bool,"policy_ok":bool,"message":"…"}` |
| `disable [--reason T] --actor J [--json]` | executor (`lockdown.disable`): powrót do `normal`, polityka `normal`. Wynik `{"mode":"normal","lockdown_since":…,"policy_ok":bool,"message":"…"}` |
| `blackbox --office SLUG --reason T --actor J [--json]` | executor (`lockdown.blackbox`): `SLUG` musi równać się `LEGATTO_SLUG` z `office.env` (inaczej kod 2, `message` po polsku, nic nie zmienione). Faza synchroniczna (sekundy): stan `blackbox`/`sealing`, audyt, zamknięcie okna break-glass i `legatto-breakglass reconcile` (polityka `blackbox`, dostawca w setach nft), `systemctl disable --now` timerów danych (`pgdump`, `restore_test`, `intake_fetch`, `site_publisher`, `update`, `legatto-cron-*.timer`; włączone wcześniej zapisuje w stanie), `systemctl stop` ich usług i `legatto-export@*.service`, `systemctl stop legatto-stack.service` + `legatto-stack down`, potem `systemctl start --no-block legatto-lockdown-seal.service`. `legatto-export-prune.timer` działa dalej. Wynik `{"mode":"blackbox","state":"sealing","since":…,"breakglass_closed":bool,"stack_stopped":bool,"message":"…"}` |
| `seal` | tylko `legatto-lockdown-seal.service`: jeden strumień tar (`header.json` z etykietami wolumenów → wolumeny `legatto_db-data`, `legatto_storage-data`, `legatto_db-config` czytane z `Mountpoint`, `/var/backups/legatto/pg/`, `pii_field_key`, `pgsodium_root.key`, credential `legatto-form-key` → `manifest.json` z sha256 każdego pliku) → `age -R legatto_paths.lockdown_recipients` (tylko odbiorcy `age1pq1…`, ML-KEM-768 + X25519) → `blackbox-<UTC>.tar.age` (`0600`, fsync, rename, fsync katalogu); żadnej jawnej kopii na dysku. Dopiero gdy szyfrogram jest kompletny: `docker volume rm` trzech wolumenów, usunięcie zawartości katalogu dumpów, nadpisanie losowymi bajtami + `fsync` + `unlink` plików kluczy (także `/run/legatto/keys/pii_field_key`). Stan `sealed` i audyt `lockdown.sealed`, albo `failed` (`error`: `no_recipients`, `age_unavailable` (brak przypiętej binarki `age` ≥ 1.3), `volumes_in_use`, `no_space`, `write_failed`, `read_failed`, `age_failed`, `no_office` — nic nie zniszczone; `destroy_incomplete` — szyfrogram kompletny, ponowne uruchomienie jednostki tylko dokańcza niszczenie) i audyt `lockdown.seal_failed` |
| `unseal (--identity-file F \| --identity-stdin) --actor J [--json]` | dostawca (SSH + sudo): tożsamość age PQ (`AGE-SECRET-KEY-PQ-1…`, bez wtyczek; ze stdin trafia do `age` przez potok `/dev/fd`, nigdy na dysk). Odszyfrowanie strumieniowe, odtworzenie wolumenów (z etykietami z nagłówka), dumpów i kluczy, weryfikacja z manifestem; potem stan `normal`, polityka `normal`, `reconcile`, `systemctl restart legatto-secrets-render.service`, `enable --now` zapisanych timerów, `start --no-block legatto-stack.service`, usunięcie szyfrogramu, audyt `lockdown.unseal`. Gdy szyfrogram nie powstał (`file: null`), tożsamość nie jest potrzebna. Ponowne uruchomienie po przerwaniu jest bezpieczne. Wynik `{"mode":"normal","restored":bool,"files":N,"file":…,"policy_ok":bool,"message":"…"}` |

Kody: 20 zły tryb (`enable`/`blackbox`: już aktywne; `disable`: brak blokady; `seal`: nic do zaszyfrowania; `unseal`: brak czarnej skrzynki), 21 czarna skrzynka aktywna (`disable`), 22 czarna skrzynka niedostępna (brak poprawnych odbiorców), 30 `seal` nieudany (nic nie zniszczone), 31 `seal`: niszczenie niepełne, 40 `age` nie odszyfrował (tożsamość), 41 zawartość skrzynki uszkodzona lub niezgodna z manifestem, 42 odtworzenie nieudane. Przy kodach 2/20/21/22 z `--json` na stdout trafia `{"error":…,"message":"…"}` (po polsku). `legatto-stack up` odmawia (kod 4), dopóki tryb to `blackbox`.

**`legatto-intake fetch|process|selftest`**, **`legatto-site-publish run`**, **`legatto-worker-deploy --release-dir D`** (publicsite; root, uruchamiają obraz aplikacji z paczki po digest). Intake ma dwa procesy: `fetch` — sieć `legatto-egress-intake`, token Queues, bez klucza i bez bazy, zapis szyfrogramów do `/var/lib/legatto/intake/inbox/`; `process` — sieć `legatto-int`, klucz formularza (seed X-Wing, credential `legatto-form-key`) i rola DB `legatto_intake`, bez sieci zewnętrznej, wynik do `acks/`; `fetch` potwierdza w kolejce tylko identyfikatory z `acks/`. Koperty mają format `legatto_forms_envelope` (`LGF2`); `bundle.json` Workera musi mieć tę samą wartość `envelope`. `legatto-worker-deploy` wywołuje updater po zielonym health checku, gdy manifest ma artefakt `worker-bundle`; kod 60 = wdrożenie Workera nieudane i wycofane w Cloudflare (aplikacja na serwerze zostaje).

**`legatto-cf-bootstrap`** (publicsite; root; tylko z roli `cf_bootstrap` w oknie break-glass): jednorazowy token Cloudflare biura (TTL 24 h) wyłącznie na stdin; tworzy kolejki, Turnstile, projekt Pages, tokeny biura (Queues, Pages/Workers, DNS-01 strefy) z filtrem IP i zapisuje je do `/etc/credstore.encrypted/` (`legatto_credentials`). Żaden token nie wraca do kontrolera ani do logu. Jawne identyfikatory (konto, strefa, kolejki, sitekey) trafiają do `/etc/legatto/publicsite/cloudflare.json`. Pozostałe ścieżki toru: `intake_etc`, `cf_ca_bundle`, `publish_state`, `worker_state` w `legatto_paths`.

Pełne podkomendy publicsite (kody wyjścia są per narzędzie; wspólne 0–4 jak wyżej):
- `legatto-intake fetch|process|selftest|status|keygen [--rotate]|db-role --role legatto_intake|legatto_publisher` — `db-role` generuje hasło roli na serwerze i przekazuje do Postgresa tylko weryfikator SCRAM przez `docker exec -i supabase-db psql` na stdin (hasło nigdy w argv ani w logu). `selftest [--mode ping|verify] [--marker HEX32] [--wait S]` — podpisany POST `/api/selftest` przez Workera; `--mode verify` dodatkowo zakłada w CRM sprawę „[VERIFY] <marker>”. `--wait S` w ciągu S sekund dowodzi trzech rzeczy: (1) wiadomość pobrana z kolejki tokenem Queues to szyfrogram stałej wielkości (30 763 B, magic `LGF2`) bez znacznika i tekstu ramki — bramka hosta zachowuje kopię wyłącznie kopert self-testu (rodzaj 2); (2) procesor zapisał ją i zgłosił znacznik; (3) Cloudflare przyjął ack (wiadomość znikła z kolejki). Wynik JSON: `queue`, `received`, `removed` (`accepted`|`unconfirmed`|`retry`). Bramka hosta (`fetch`) sprawdza etapy parse/signer/signature specyfikacji LGF2 (powody kwarantanny `bad_size`, `bad_magic`, `bad_version`, `bad_kind`, `unknown_signer`, `bad_signature`), potem `unknown_office_kid` i `expired`; podpis HS1 = Ed25519 (`ed25519.py`) **i** ML-DSA-65 (`legatto_pq.py` z `legatto_paths.lib_pq`), `signers.d/<kid>.pub` = base64 klucza HS1 (1984 B), inne pliki są pomijane. `keygen` zapisuje `keys/current.json` = `{"v":2,"kid","alg":"xwing","pub"}`, credential `legatto-form-key` (linie `<kid> <seed>`) i klucz HS1 self-testu (`legatto-selftest-key` = base64 64 B, `selftest.pub` = base64 1984 B). Kody: 5 = zainstalowane wydanie mówi inną wersją koperty niż narzędzia hosta (`keygen`: `bundle.json` Workera bez `"envelope":"LGF2"` albo obraz aplikacji bez klucza X-Wing; nic nie zapisane, role traktują to jako „czeka na wydanie”), 30 = nie dotarło albo nie usunięte w czasie, 31 = klucz istnieje (`keygen`), 32 = dowód nieudany (jawny tekst w kolejce albo ack nieprzyjęty). Test akceptacyjny formularza (kryterium `form.selftest`) wywołuje `selftest --mode verify --wait 300`, sprawdza sprawę w CRM i potem ją usuwa;
- `legatto-site-publish run|drift|status|guard --dir D` — kod 20: strażnik „zero adresu” odrzucił build;
- `legatto-worker-deploy --release-dir D [--actor J] [--no-selftest] [--selftest-timeout S] [--force]`, `legatto-worker-deploy status` — kody 0/1/2/3/4 jak wspólne, 5 = `bundle.json` Workera ma inną wartość `envelope` niż `legatto_forms_envelope` (nic nie wdrożone, sekrety Workera czekają; role traktują to jako „czeka na wydanie”), 60 = wdrożenie nieudane i wycofane w Cloudflare. Zmienne Workera: `OFFICE_FORM_PUB`, `OFFICE_KID`, `SELFTEST_PUB`; sekret `SIGNING_KEY` = klucz HS1 (64 B) generowany na serwerze (`legatto-cf-bootstrap`), który przy tym usuwa z `signers.d` pliki niebędące kluczami HS1. `--no-selftest` i `--force` są tylko do pracy w oknie break-glass; updater ich nie używa.

### 4.7 Łańcuch wydań

Dokumenty i schematy (`release/schema/`, JSON Schema 2020-12):

| Dokument | Schemat | Ścieżka względem `legatto_update_base_url` | Namespace sshsig | Podpisuje |
|---|---|---|---|---|
| indeks | `index.schema.json` (`legatto-index/1`) | `index.json` | `legatto-index` | klucze wydań |
| manifest | `manifest.schema.json` (`legatto-release/1`) | `releases/<v>/manifest.json` | `legatto-release` | klucze wydań |
| atestacja canary | `attestation.schema.json` (`legatto-canary/1`) | `releases/<v>/attest/canary.json` | `legatto-canary` | klucz programowy serwera canary |
| promocja | `promotion.schema.json` (`legatto-promote/1`) | `releases/<v>/promote/<early\|stable>.json` | `legatto-promote` | klucze wydań |
| KRL | format OpenSSH KRL | `revoked.krl` | `legatto-revoke` | klucze wydań |
| polityka serwera | `policy.schema.json` (`legatto-policy/1`) | lokalnie `/etc/legatto/update/policy.json` | — (Ansible, break-glass) | — |
| plan Ansible dostawcy | — (prywatne narzędzia dostawcy) | poza serwerem | `legatto-plan` | klucz operatora |

**Podpisy.** `ssh-keygen -Y sign -f <klucz> -n <namespace> <plik>`; plik podpisu leży obok dokumentu jako `<plik>.<signer-id>.sig`, gdzie `signer-id` to część lokalna principala (`manifest.json.release-a.sig`). Weryfikacja na serwerze wyłącznie OpenSSH z Ubuntu: dla każdego `*.sig` `ssh-keygen -Y find-principals`, potem `ssh-keygen -Y verify -f /etc/legatto/update/allowed_signers -I <principal> -n <namespace> -s <sig> < <plik>`; podpis z kluczem w KRL nie liczy się. Wymagana liczba podpisów od **różnych** principali: `policy.json.signatures_required` (dziś 1).

**Podpis post-kwantowy** (`legatto_signature.pq`). Obok każdego `<plik>.<signer-id>.sig` w namespaces `legatto-release`, `legatto-promote`, `legatto-index` i `legatto-revoke` leży `<plik>.<signer-id>.pqsig` (osobne rozszerzenie, bo `signer-id` może zawierać kropki): jedna linia `legatto-pqsig-v1 ml-dsa-65 <base64 3309 B>\n`. Podpis to czyste ML-DSA-65 (FIPS 204, bez prehash) nad tymi samymi bajtami dokumentu co sshsig, z kontekstem = nazwa namespace w ASCII; u dostawcy `openssl pkeyutl -sign -pkeyopt context-string:<namespace>` (OpenSSL ≥ 3.5, klucz na stdin). Serwer sprawdza go `legatto_pq.verify(klucz, dokument, podpis, ctx=namespace)` (§1 pkt 5). Principal liczy się do `signatures_required` tylko, gdy jego `.sig` **i** `.pqsig` są poprawne; brak `.pqsig`, inny kontekst albo klucz innego principala = podpis się nie liczy. Atestacja canary (`legatto-canary`) i plan (`legatto-plan`) mają tylko sshsig. Unieważnienie klucza PQ = KRL sparowanego klucza ssh tego principala.

`allowed_signers` (`trust/allowed_signers`; na serwerze zmiana tylko w oknie break-glass):

```
release-a@legatto.pl namespaces="legatto-release,legatto-promote,legatto-index,legatto-revoke" sk-ssh-ed25519@openssh.com AAAA…
release-b@legatto.pl namespaces="legatto-release,legatto-promote,legatto-index,legatto-revoke" sk-ssh-ed25519@openssh.com AAAA…
canary@legatto.pl namespaces="legatto-canary" ssh-ed25519 AAAA…
```

Dziś istnieje jeden klucz sprzętowy: `release-b` (zapasowy offline) zostanie dopisany przed pierwszą instalacją produkcyjną. Testy używają programowych kluczy ed25519 generowanych w teście; `allowed_signers` z kluczami testowymi istnieje tylko na serwerach z `legatto_env: test`.

`pq_signers` (`trust/pq_signers` → `legatto_paths.pq_signers`; źródło dla roli: `legatto_update_pq_signers_src`, zasady jak `allowed_signers`): linie `<principal> ml-dsa-65 <base64 klucza publicznego 1952 B>`, `#` zaczyna komentarz; dokładnie jeden klucz na principal wydań; namespaces wynikają z `allowed_signers`.

**Reguły serwera** (updater; dokumenty mogą je tylko zaostrzyć):
1. Indeks: podpisy ważne, `sequence` ≥ ostatnio widzianego, `expires` w przyszłości, `expires − issued_at` ≤ `index_max_validity_days`; inaczej `upd=stale`, nic się nie instaluje.
2. Manifest: podpisy, `sha256` manifestu równy wpisowi w indeksie, zgodność ze schematem, `expires` w przyszłości, `sequence` > zainstalowanego i `version` > zainstalowanej (poza `rollback` admina), `min_installed` i `min_contract_version` spełnione.
3. Artefakty: rozmiar i `sha256` każdego pliku; digesty po `docker load` równe `images[].digest`; `binary` ∈ `legatto_binary_allowlist`, `deb` ∈ `legatto_deb_allowlist`; pliki `config` tylko dla applierów z `legatto_appliers` i ich stałych celów. Artefakt o tym samym `sha256` co plik już na serwerze (zachowane wydanie `releases/<v>/artifacts/` albo pobrany inny kandydat) updater dowiązuje twardo zamiast pobierać i przed użyciem liczy jego `sha256` od nowa; archiwum obrazów nie jest ładowane (`docker load`), gdy wszystkie jego obrazy `repo@digest` już są w magazynie Dockera.
4. Kanał `canary` instaluje każde poprawne wydanie. `early` wymaga `promote/early.json`, `stable` — `promote/stable.json` i ważnego `promote/early.json`; oba wiążą `manifest_sha256` i `canary_attestation_sha256` atestacji z wynikiem `PASS` i ważnym podpisem canary. Security przechodzi tę samą drogę.
5. Opóźnienia liczone od lokalnego first-seen dokumentu promocji: `min_delay_hours[type][channel]` z `policy.json` (min. feature 24/48 h, security 2/4 h); `promoted_at` niczego nie przyspiesza. Skok zegara > `clock_jump_block_minutes` blokuje instalację. `legatto-update.timer` sprawdza indeks co `legatto_update_timer_interval[kanał]` z rozrzutem `legatto_update_timer_jitter[kanał]` (canary 15 min, early i stable 1 h); interwał wpływa tylko na to, jak szybko serwer zauważy dokument, nie na opóźnienia.
6. `type=feature` zawsze czeka na `update.approve`. Każde poszerzenie egress (`legatto-egress diff` → 40) wstrzymuje całe wydanie do zgody admina, niezależnie od typu. `security` instaluje się sam w `install_window`, gdy `auto_security` i brak opt-outu admina.
7. Health check (`healthchecks` z manifestu, limit `health_timeout_seconds`); porażka → auto-rollback obrazów, konfiguracji i binariów, baza bez zmian. `http:<crm|admin>:<ścieżka>` = `legatto-stack probe --surface …` (kody 0 / 43): żądanie HTTPS przez Caddy z krótkotrwałego kontenera obrazu działającego kontenera `app` (Node 24, OpenSSL ≥ 3.5, stały skrypt; sieć hosta, uid `legatto_container_uid`, tylko odczyt, bez uprawnień), bo OpenSSL 3.0 hosta nie wynegocjuje `legatto_tls_curves` (`x25519mlkem768`). Adres jak klienci tailnetu i hairpin pg_net: crm → `LEGATTO_TS_IP4`, admin → `LEGATTO_TS_IP6`; SNI i `Host` = nazwa powierzchni, certyfikat sprawdzany dla tej nazwy (zaufane: korzenie Node i `legatto_paths.caddy_cert`).

**Budowa i publikacja.** Paczkę składa `release/build.sh` z tego repozytorium (commit `legatto-node` + wydanie aplikacji z `release/app.lock`; `manifest.source` = `node` i `app`); CI (`release-build.yml`) buduje z tego samego commita wzorzec z atestacją pochodzenia, dostawca podpisuje tylko zgodny manifest. Archiwum obrazu o niezmienionym `ref`+`digest` ma w kolejnych wydaniach te same bajty (sha256). Narzędzia publikacji dostawcy (prywatne; serwer tylko czyta): obiekty w `releases/<v>/` są niezmienne (`If-None-Match: *` i blokada bucketu R2 na `v1/releases/`); obiekt identyczny z artefaktem wcześniejszego wydania jest kopiowany po stronie R2 (`CopyObject`), nie wysyłany ponownie. `index.json` i `transparency.log` zmieniają się przez compare-and-swap. `transparency.log` to JSONL z łańcuchem hashy; każda zmiana dopisuje do niego wpis: `release.published`, `release.attested`, `release.promoted`, `release.yanked`, `index.resigned`, `index.published`.
- `attest-publish`: pobiera atestację z serwera canary (`legatto_paths.update_attest/<v>/`, SSH w oknie break-glass canary) albo z kopii lokalnej. Sprawdza schemat, podpis `canary@` (`legatto-canary`, `allowed_signers`), zgodność `manifest_sha256`/`version`/`sequence` z opublikowanym, podpisanym manifestem i wpisem indeksu oraz `verify_report_sha256`. Wgrywa `attest/verify-report.json`, `attest/canary.json.canary.sig` i na końcu `attest/canary.json`. Indeksu nie zmienia: `attestation_sha256` wpisuje dopiero promocja. Opublikowany wynik `FAIL` jest ostateczny dla tej wersji.
- `resign-index`: nowy podpis indeksu bez zmian w wydaniach (`sequence` + 1, `issued_at` = teraz, `expires` = `issued_at` + `legatto_index_validity_days`). Dostawca uruchamia go co najmniej raz w miesiącu, gdy nie było publikacji ani promocji, i po wygaśnięciu indeksu (`upd=stale`).
- `yank`: ustawia `yanked: true` i `yanked_reason` (publiczny, ≤ 500 znaków). Wpis zostaje w indeksie, więc wersji ani `sequence` nie da się użyć ponownie; flagi nie da się cofnąć. Updater pomija wpisy `yanked` (nie pobiera ich i nie instaluje na żadnym kanale), a promocja i `attest-publish` ich odmawiają. Serwer, który już zainstalował wycofane wydanie, zostaje na nim do następnego (zdalnego rollbacku nie ma) i dziś nie zgłasza tego stanu osobno.

### 4.8 Paczka i appliery

Paczka to katalog `releases/<v>/` z płaskimi plikami wymienionymi w `manifest.artifacts` (nazwy bez katalogów). Rodzaje: `legatto_artifact_kinds`. Kolejność przełączania: `legatto_appliers`. Stałe cele applierów (kod updatera, nie manifest):

| Applier | Cel | Walidator (przed jakąkolwiek zmianą) |
|---|---|---|
| `sql-migrations` | migrator (`docker compose run --rm migrator`) | nazwy rosnące, brak zastosowanych plików ze zmienionym hashem |
| `deb` | `apt-get install ./<plik>.deb` | `Package` z `dpkg-deb -f` ∈ allowlista, wersja = manifest |
| `binary` | `/opt/legatto/bin/<v>/<nazwa>`, symlink `bin/current` | sha256, `--version`; dla caddy `caddy validate` |
| `env-template` | `/run/legatto/env/*.env` (przez `legatto-secrets-render`) | tylko placeholdery z §4.1 i znane sekrety |
| `egress` | `legatto-egress apply` | `legatto-egress check`, `diff` |
| `systemd-unit` | `/etc/systemd/system/legatto-{stack,cron@,cron-*,secrets-render}.*` | `systemd-analyze verify`; każde `Exec*=` tylko z `/opt/legatto/sbin/` (narzędzia Ansible) albo `/opt/legatto/bin/current/`, bez powłoki (`/bin/sh -c`) i bez prefiksów `+`/`!`; jako root (bez `User=` lub `User=root`) mogą działać wyłącznie `legatto-stack.service` i `legatto-secrets-render.*`, a ich `Exec*=` muszą wskazywać `/opt/legatto/sbin/` — nigdy plik z paczki (`/opt/legatto/current/`, `/opt/legatto/bin/`); `legatto-cron@.service` ma `DynamicUser=yes`; pozostałe jednostki mają `User=` inny niż root; zakaz `PermissionsStartOnly` i rozszerzania `AmbientCapabilities`/`CapabilityBoundingSet`. `legatto-acme.*` instaluje Ansible (nie paczka) |
| `caddy-site` | `/etc/caddy/sites.d/*.caddy` | `caddy validate` z globalnym Caddyfile; zakaz `bind` i listenerów |
| `functions` | obraz `functions` (bez montowań) | struktura i rozmiar |
| `compose` | `/opt/legatto/releases/<v>/compose/`, symlink `current` | `docker compose config -q`; zakaz `privileged`, `network_mode: host`, `pid: host`, `ports` poza `127.0.0.1`, bind-mountów spoza allowlisty, `cap_add` spoza listy, sieci spoza `legatto_docker_networks`; `extra_hosts` tylko dokładnie te pary: `auth` → `host.docker.internal:172.30.1.10` (`legatto_ip_int_net.app`), `db` → `${LEGATTO_HOST_CRM}:${LEGATTO_TS_IP4}` (hairpin pg_net) |
| `worker` | `legatto-worker-deploy` | hash `worker.entry_sha256` |

Nigdy przez paczkę (tylko dostawca w oknie break-glass otwartym przez biuro): `allowed_signers`, `pq_signers`, `policy.json`, KRL na start, polityka Headscale, nftables, sshd, sudoers, auditd, globalny Caddyfile, `legatto-acme`, jednostki i ACL bazowe proxy hosta, `office.env`, `pinned.json`, sekrety, sam updater i executor, `legatto_pq.py`, binarka `age`.

Docker daemon (`/etc/docker/daemon.json`, rola `docker`, platform): `"bridge":"none"`, `"ip":"127.0.0.1"`, `default-network-opts.bridge.com.docker.network.bridge.host_binding_ipv4 = 127.0.0.1`, `"iptables":true`, `"ip6tables":true`, `"live-restore":true`, `"log-driver":"journald"`, `"no-new-privileges":true`, `"dns":["172.30.0.53"]` (`legatto_ip_host_net.dns_blackhole`), `"features":{"containerd-snapshotter":true}` (obrazy `repo@sha256` z `docker load` przy `pull_policy: never`). Tabela `inet legatto` (net) wystawia łańcuchy `egress_out` i `egress_fwd`, które wypełnia `/etc/nftables.d/egress.nft` (egress).

Stałe adresy w `legatto-int`: `legatto_ip_int_net` (app `172.30.1.10`; pula dynamiczna `172.30.1.128/25`). Kontener `auth` ma `extra_hosts: host.docker.internal:172.30.1.10`, a hook wysyłki e-maili to `http://host.docker.internal:3001/_internal/auth-hooks/send-email` — GoTrue przyjmuje `http://` tylko dla localhost i `host.docker.internal`.

### 4.10 Sekrety

- Repozytorium nie zawiera żadnych sekretów. Poświadczenia usług zewnętrznych dostawcy (dziś tylko token push monitoringu) są w jego prywatnym magazynie (sops) i nie trafiają na serwer w jawnej postaci poza credstore systemd.
- **Sekrety serwera** powstają na serwerze (`legatto-secrets init`, `cf_bootstrap`, `legatto-intake keygen`) w `/etc/legatto/secrets/` (0700/0400) albo w `/etc/credstore.encrypted/` (`legatto_credentials`, `LoadCredentialEncrypted=`). Token Cloudflare biura i token DNS-01 tworzy `cf_bootstrap` tokenem jednorazowym (TTL 24 h) podanym interaktywnie; nie trafiają do magazynu dostawcy.
- Klucz pól PII: `/run/legatto/keys/pii_field_key` (tmpfs), do kontenera `app` jako compose secret.

## 6. Testy

Każdy katalog `tests/<obszar>/` ma wykonywalny `run.sh` (kod 0 = PASS), działający na samym tym repozytorium, bez sekretów i bez Ansible; Docker dozwolony (obrazy po digest). Klucze w testach: programowe ed25519 i ML-DSA-65 tworzone w katalogu tymczasowym (ML-DSA-65: OpenSSL ≥ 3.5, gdy jest; inaczej deterministyczny podpisujący testów `tests/updater/lib/mldsa_sign.py`, bajt w bajt zgodny z `openssl pkeyutl -pkeyopt deterministic:1`, przez `tests/release/fake_openssl.py`). `tests/run.sh` uruchamia wszystkie obszary.

- **net:** `legatto-audit` (append, verify, wykrycie modyfikacji, usunięcia i zamiany wpisów, równoległe zapisy), maszyna stanów `legatto-breakglass` z atrapami headscale/nft, `legatto-policy render` na plikach wzorcowych, `legatto-fw`, `legatto-tailnet`, zgodność stałych z kontraktem.
- **platform:** kopia upstream Supabase zgodna z tree hash, `docker compose config` upstream + override (Studio, postgres-meta, imgproxy i supavisor tylko w profilu `disabled`, bez obrazów w paczce), walidatory compose/unit/strony Caddy, szablony env, narzędzia `legatto-{secrets,acme,stack}`, jednostki z `bundle/systemd`; `legatto-stack probe --surface` na prawdziwym TLS: kontener z bazowego obrazu runtime aplikacji przeciw serwerowi tylko `X25519MLKEM768` (grupa, SNI/Host, IPv4/IPv6, zaufanie i nazwa certyfikatu, kody), a Python/OpenSSL 3.0 Ubuntu 24.04 do tego serwera się nie łączy.
- **updater:** zły podpis, zły namespace, klucz w KRL, za mało podpisów, zmieniony artefakt i digest, starsze wydanie, brak promocji, niespełnione opóźnienie, feature i poszerzenie egress bez zgody, wygasły indeks, skok zegara, nieudany health check → rollback, bootstrap z serwera wydań (promocja kanału, `--bundle` tylko w teście), ponowne użycie niezmienionych archiwów obrazów bez `docker load`, „zainstaluj teraz” (pomija tylko okno); podpis PQ: indeks, manifest, promocja i KRL tylko z jednym z dwóch podpisów (brak `.pqsig`, `.pqsig` innego klucza, innego namespace, uszkodzony, `.pqsig` bez `.sig`) odrzucone, principal bez klucza w `pq_signers` się nie liczy, atestacja canary bez `.pqsig` przyjęta, brak lub uszkodzony `pq_signers` = kod 4, rollback do wydania bez `.pqsig` = kod 4 bez zmian, `sig_pq` w `update.json`.
- **console:** wektory RFC 6238, anty-replay TOTP, scrypt, walidacja żądań spoolu, sesje i CSRF panelu, wylogowanie po bezczynności, przewodnik pierwszej konfiguracji, jednorazowy pakiet odzyskiwania (ZIP bez hasła, potwierdzenie, reset dostawcy), blokada i czarna skrzynka (potwierdzenie identyfikatorem biura, odmowa logowania i żądań), eksport tylko dla właściciela sesji, enkoder QR.
- **publicsite:** Worker (rozmiar koperty, Turnstile, podpis, selftest), bramka hosta na statycznych wektorach LGF2 aplikacji (HS1 przez `ed25519.py` + `legatto_pq.py`, każdy negatyw etapów parse/signer/signature) i na kopertach Workera, strażnik „zero adresu", dwuprocesowy intake na atrapie kolejki, kod 5 dla wydania LGF1.
- **ops:** `legatto-health` (pola payloadu tylko z allowlisty, test negatywny z danymi osobowymi w logach), `legatto-recovery-pack`, `legatto-export` (odmowy, kształt wyniku, prawa plików, odszyfrowanie hasłem z porównaniem manifestu, hasło tylko w `result.json`, błędy bez plików częściowych, TTL), `legatto-pgdump` i `legatto-restore-test`; strażnik post-kwantowy `pqguard` (`tests/ops/test_pq_guard.py`, bez Dockera): kod produkcyjny (wszystko poza `tests/`, `docs/`, fixture'ami i testami) nie zawiera sealed boxa, klasycznych kluczy age (`age1` + 58 znaków, wyrażeń `age1[…]`, `AGE-SECRET-KEY-1`), gołego uzgodnienia X25519 ani nazw kluczy LGF1; wyjątki tylko z listy w teście z uzasadnieniem (`docs/SECURITY.md` §9).
- **egress:** render ACL i nft, `diff` (poszerzenie vs zawężenie, wpisy przypięte, wpisy IP), Smokescreen allow/deny.
- **release:** dobre i złe dokumenty każdego schematu z `release/schema/` (+ referencyjny `jsonschema`, gdy dostępny); `release/lib/relcore.py`: łańcuch `transparency.log`, semver, `allowed_signers`, `pq_signers` (duplikat, inny algorytm, zła długość), `Signer` z kluczem ML-DSA-65 (`.sig` + `.pqsig`, klucz `.age` odszyfrowany raz na proces, odmowy: brak klucza, klucz innego principala, czysty PEM bez `LEGATTO_ALLOW_SOFTWARE_KEY=1`), reguła AND przy weryfikacji (brak `.pqsig`, inny klucz, inny namespace, `.pqsig` bez `.sig`; atestacja canary bez `.pqsig`), magazyn plikowy i R2 (atrapa S3: `If-None-Match`/`If-Match`, HEAD z `x-amz-meta-sha256`, kopia po stronie serwera, blokada bucketu 409); `release/build.sh` na atrapie repozytorium: pełna paczka zgodna ze schematem, `manifest.source` = commit node + wydanie aplikacji, budowa jak w CI (bez pamięci obrazów) równa poza bajtami archiwów obrazów, ponowne użycie archiwów o niezmienionym digest z pamięci lokalnej i z opublikowanego wydania (sha256 z podpisanego hybrydowo manifestu, podmienione archiwum odrzucone), odmowy (brudne drzewo, istniejący katalog, brak specyfikacji).
- **pq:** `sbin/legatto_pq.py` na Pythonie 3.12 i 3.9: wektory NIST ACVP (ML-DSA-65 `keyGen` oraz `sigVer` — interfejs zewnętrzny z kontekstem, wewnętrzny, zewnętrzne μ), klucze i podpisy z OpenSSL (`pkeyutl`) i `@noble/post-quantum` (puste wiadomości, kontekst 0 i 255 B), negatywy (każdy bajt podpisu, inny kontekst i komunikat, złe długości, klucz innego podpisującego, niekanoniczne kodowanie podpowiedzi, granica normy `z`), wartości brzegowe `UseHint`/`Power2Round`, czas weryfikacji i wyprowadzenia klucza < 1 s.
