# Bezpieczeństwo

## 1. Zgłaszanie podatności

Podatności w Legatto zgłaszaj **prywatnie**:

- oprogramowanie serwera biura (to repozytorium): GitHub Security Advisories, `https://github.com/JakubLog/legatto-node/security/advisories/new` (prywatne zgłaszanie podatności jest włączone);
- aplikacja (`JakubLog/legatto`): e-mailem na `kontakt@legatto.pl` z tematem „Podatność". Prywatne zgłaszanie podatności nie jest jeszcze włączone w tym repozytorium (stan na 2026-11-23); po włączeniu kanałem będzie `https://github.com/JakubLog/legatto/security/advisories/new`.

Nie zgłaszaj podatności w publicznych issues. Domena Legatto nie ma osobnego adresu `security@`; `kontakt@legatto.pl` jest też kanałem zapasowym dla serwera biura.

W zgłoszeniu podaj: komponent i wersję (panel biura → Aktualizacje pokazuje wersję), kroki odtworzenia, skutek. Nie testuj na serwerach biur — wszystkie serwery produkcyjne przetwarzają dane wyborców.

Dostawca potwierdza zgłoszenie, ocenia je i wydaje poprawkę jako wydanie `security`. Aktywnie wykorzystywaną podatność dostawca zgłasza przez platformę ENISA do CSIRT-u w terminach CRA art. 14: wczesne ostrzeżenie w 24 h, zgłoszenie w 72 h, raport końcowy najpóźniej 14 dni od udostępnienia poprawki.

## 2. Model zaufania — strony

| Strona | Rola |
|---|---|
| Biuro poselskie | administrator danych; właściciel projektu Hetzner, konta Cloudflare i domeny; jedyny, kto otwiera dostęp serwisowy i zatwierdza wydania funkcjonalne |
| Dostawca Legatto | wytwórca oprogramowania i podmiot przetwarzający; podpisuje wydania, utrzymuje hosting wydań i monitoring; dostęp do serwera tylko w oknie od biura |
| Hetzner | dostawca VPS i backupu; ma dysk, pamięć i kopie |
| Cloudflare | hosting strony posła, Workera, kolejki (konto biura) i hostingu wydań (konto dostawcy) |
| Usługi zewnętrzne | Resend (zawsze: e-maile logowania), opcjonalnie Anthropic lub Mistral AI, GetResponse lub Resend (newsletter), usługi push — tylko po włączeniu przez biuro; przy AI i newsletterze tylko dostawcy zaznaczeni przez biuro |

## 3. Co dostawca może, a czego nie może bez zgody biura

| Może bez zgody biura | Nie może bez zgody biura |
|---|---|
| opublikować podpisane wydanie `security`, które zainstaluje się samo po canary, promocji i minimalnych opóźnieniach (biuro może wyłączyć automat w panelu) | połączyć się po SSH ani z panelem biura poza oknem break-glass |
| widzieć status techniczny: wersję, wynik weryfikacji podpisu, dysk, RAM, wiek kopii, liczniki (bez danych osobowych) | odczytać backupu, kolejki formularzy ani kluczy danych |
| zarządzać hostingiem wydań `updates.legatto.pl` i swoją instancją monitoringu | zainstalować wydania `feature` ani poszerzyć listy dozwolonych połączeń wychodzących — oba wymagają zatwierdzenia w panelu |
| — | zmienić kluczy zaufania updatera, polityki ACL, firewalla, sshd, sudoers poza oknem break-glass |
| — | wejść na konto Cloudflare biura po instalacji ani do projektu Hetzner (brak stałej roli) |

Mechanizmy:
- **Dostęp serwisowy:** ACL Headscale i sety nftables odcinają konta dostawcy poza oknem; okno 1–8 h otwiera admin biura kodem TOTP (TOTP sprawdza uprzywilejowany executor, nie panel). Jedyny wyjątek to okno bootstrap pierwszej instalacji (6 h od fazy A, zanim biuro ma konto panelu): dostawca może je raz przedłużyć o 1–6 h (`legatto-breakglass extend-bootstrap`), z wpisem audytu `breakglass.extend` widocznym potem w panelu biura; po pierwszym koncie panelu albo po wygaśnięciu okna — nie. Innego okna dostawca nie otworzy ani nie wydłuży, może je tylko skrócić. Każde okno ma podsumowanie: logowania, polecenia sudo z wyjściem, uruchomienia Ansible.
- **Ansible:** łączy się tylko w oknie; każde uruchomienie wymaga planu (`--check --diff`) podpisanego kluczem sprzętowym operatora, nie starszego niż 4 h, z niezmienionym stanem obu repozytoriów.
- **Dziennik audytu:** `/var/log/legatto/audit.log`, JSONL z łańcuchem hashy, tylko dopisywanie (`chattr +a`), jeden zapisujący; kotwica łańcucha (`aseq`, `ahead`) co 5 min trafia do monitoringu poza serwerem. Wpis `sudo.command` powstaje tylko z rekordu journald, którego `_UID` (poświadczenia gniazda, nie treść wiadomości) należy do użytkownika wskazanego w linii sudo, a `_EXE`, jeśli jest, to `sudo`. Linię w formacie sudo wysłaną przez inne konto (np. `logger -t sudo` z konta usługi) `legatto-audit-ssh` pomija i odnotowuje w swoim dzienniku journald. Wpisy `ssh.login`, `ssh.logout` i `ssh.fail` powstają tylko z rekordów jednostki `ssh.service` (pole `_SYSTEMD_UNIT`, które journald ustala z cgroup nadawcy); rekordy z kilkoma wartościami `SYSLOG_IDENTIFIER` albo `MESSAGE` (np. `logger --journald`) są pomijane.
- **Blokada i czarna skrzynka:** admin biura może w panelu natychmiast zamknąć CRM dla wszystkich i unieważnić sesje (blokada tymczasowa, odwracalna z panelu) albo, przy podejrzeniu przejęcia serwera lub urządzeń biura, uruchomić czarną skrzynkę: dane (baza, pliki, lokalne dumpy, klucze danych) są szyfrowane do post-kwantowego klucza dostawcy (age, odbiorca `age1pq1…`: ML-KEM-768 + X25519) i usuwane w jawnej postaci, biuro traci dostęp, dostawca dostaje tylko SSH do odszyfrowania. Klucz prywatny czarnej skrzynki leży u dostawcy offline, zaszyfrowany hasłem z 10 słów (`age -p`) przechowywanym na papierze osobno od pliku. Każda zmiana trybu jest w dzienniku audytu i w monitoringu (`lk`, stan `down`).

**W oknie break-glass dostawca ma roota, czyli technicznie wszystko.** Kontrola jest wtedy organizacyjna i detekcyjna: zgoda biura, limit czasu, zapis sesji, log zakotwiczony poza serwerem, podsumowanie dla biura.

## 4. Gdzie architektura nie chroni

1. **Urządzenie pracownika.** Zainfekowany laptop z ważną sesją widzi to, co pracownik. Headscale nie sprawdza stanu urządzeń.
2. **Dostawca jako wytwórca.** Podpisane wydanie jest docelowo **równoważne rootowi**: pakiety `.deb`, binaria i skrypty instalacyjne działają jako root. Typowane appliery chronią przed przypadkową zmianą granic i wymuszają jawność, nie przed złośliwym podpisującym. Łańcuch wydań spowalnia i ujawnia, nie uniemożliwia: podpis kluczem sprzętowym, przebudowa porównawcza z CI, canary z atestacją, jawna promocja, minimalne opóźnienia liczone przez serwer, zgoda biura na `feature` i poszerzenie egress, publiczny `transparency.log`.
3. **Maszyna podpisu w chwili podpisu.** Klucz sprzętowy chroni przed kradzieżą klucza, nie przed podpisaniem podmienionej treści. Ograniczają to przebudowa porównawcza, canary i opóźnienia.
4. **Jeden podpis wydań.** Wymagany jest jeden podpisujący z dwóch (`release-a` na YubiKey wydań, `release-b` na zapasowym YubiKey offline). Podpisujący liczy się tylko wtedy, gdy dokument ma jego ważny podpis kluczem sprzętowym (sshsig) **i** ważny podpis ML-DSA-65 (`.pqsig`; klucz w pliku zaszyfrowanym `age -p`, hasło na papierze, §9). Do podpisu wystarcza więc kradzież YubiKey z PIN-em razem z plikiem klucza ML-DSA-65 tego samego podpisującego i jego hasłem; jedno bez drugiego nie wystarcza. Oba klucze i zapasowy klucz atestacji canary są w kotwicach od pierwszego biura, więc utrata jednego klucza nie blokuje wydań; rotacja klucza nadal wymaga okna break-glass w każdym biurze.
5. **Dostawca VPS.** Hetzner ma dysk, pamięć, konsolę i kopie. Dane w spoczynku nie są szyfrowane kluczem biura (szyfrowanie LUKS jest kwestią otwartą).
6. **Operator strefy DNS biura.** Kto kontroluje strefę domeny biura w Cloudflare, może przekierować `vpn.<domena>`, uzyskać certyfikat i podszyć się pod koordynatora tailnetu. Zabezpieczenie: twarde zabezpieczenie konta Cloudflare biura (klucz sprzętowy), CAA, monitoring logów CT.
7. **Cloudflare i konto CF biura.** Podmiana strony lub Workera pozwala czytać nowe zgłoszenia w locie. Szyfrowanie formularza w przeglądarce zawęża to do czynnej podmiany skryptu strony.
8. **Root na serwerze.** Obchodzi egress, fałszuje status, może dopisać własny węzeł do tailnetu. Zostaje kotwica dziennika audytu poza serwerem.
9. **Usługi wielodostępne na allowliście.** Poczta, push, AI są kanałem wycieku mimo filtra po nazwie hosta, bo cudze konto u tego samego dostawcy ma tę samą nazwę. Dlatego są wyłączone domyślnie (poza e-mailami Auth przez Resend).
10. **Trwała blokada.** Utrata urządzeń biura, kont panelu i pakietu odzyskiwania zostawia tylko konsolę VPS (konto `recovery`, hasło też w pakiecie).
11. **Czarna skrzynka a uprzywilejowany napastnik.** Szyfrowanie chroni dane przed tym, kto przejmie serwer **później** (kradzież dysku, kopia Hetzner, wejście po incydencie). Napastnik, który już ma roota, mógł skopiować dane wcześniej. Usunięcie plików na dysku SSD i w kopiach Hetzner sprzed włączenia nie jest bezpiecznym wymazaniem — o starych kopiach decyduje Owner projektu Hetzner po incydencie. Odszyfrowanie zależy od klucza dostawcy: jego utrata oznacza utratę danych z czarnej skrzynki (zostają wcześniejsze kopie Hetzner).
12. **Kryptografia klasyczna w podpisach pomocniczych i w logowaniu SSH (ryzyko resztkowe migracji post-kwantowej).** Komputer kwantowy złamałby Ed25519, X25519 i ECDSA. Klasyczne zostają świadomie: atestacja canary, akceptacja planów i podpisy commitów dostawcy, atestacja CI i cosign (Sigstore), logowanie operatorów i klucz hosta SSH, TLS narzędzi hosta (OpenSSL 3.0) i warstwa sterująca tailnetu (Noise). Żaden z tych podpisów sam nie instaluje wydania ani niczego nie wdraża: o instalacji decyduje podwójny podpis wydań (pkt 2 i 4), a wdrożenie wymaga też klucza SSH operatora i okna break-glass. Szczegóły, kompensacje i wyzwalacze przeglądu: §9.2.

## 5. Dostęp i powierzchnia ataku

- Z internetu: wyłącznie Headscale (`443/tcp`, `3478/udp`, `41641/udp`). API Headscale bez kluczy API; brak publicznych rekordów `app.`/`admin.app.`.
- CRM, panel i SSH: tylko w tailnecie. Panel i funkcje wrażliwe aplikacji (`admin-*`, eksport) są dostępne tylko na `admin.app.<domena>` (adres IPv6 tailnetu, tylko `tag:office-device`); na `app.<domena>` Caddy zwraca 404, a baza z `legatto.surface_enforce=on` odrzuca wywołania bez nagłówka powierzchni admin. Na serwerze nie ma konsoli bazy (Supabase Studio, postgres-meta): bazę zmieniają tylko migracje wydania, a dostawca w oknie break-glass — `psql` w kontenerze `db`.
- **MCP tylko w tailnecie.** Serwer MCP aplikacji działa wyłącznie pod `https://app.<domena>/api/mcp` w sieci biura — dla klientów lokalnych na urządzeniach w tailnecie (Claude Code, Cursor, VS Code, Claude Desktop z rozszerzeniem `.mcpb` Legatto). Nie ma publicznego endpointu ani Cloudflare Tunnel; claude.ai w przeglądarce i w aplikacji mobilnej nie jest obsługiwane. MCP jest domyślnie wyłączone i działa tylko przy włączonym asystencie AI; narzędzie AI na urządzeniu przekazuje dane CRM do swojego dostawcy modelu.
- Formularz publiczny: treść szyfruje przeglądarka (koperta `LGF2`: X-Wing = ML-KEM-768 + X25519); Worker sprawdza rozmiar, Turnstile, limity, szyfruje metadane tak samo i podpisuje kopertę podpisem hybrydowym (HS1: Ed25519 + ML-DSA-65); serwer odbiera kolejkę dwoma procesami — z siecią bez klucza i z kluczem bez sieci.
- Egress: kontenery w sieciach bez trasy na zewnątrz, proxy z allowlistą nazw per rola, nftables per użytkownik, adres metadanych zawsze odcięty. Wydanie może allowlistę zawęzić; każde poszerzenie czeka na zgodę admina.

## 6. Transfery poza EOG

| Usługa | Kiedy | Dane |
|---|---|---|
| Resend (USA) | **zawsze** — e-maile logowania do CRM (potwierdzenia, reset hasła) z domeny biura; dodatkowo powiadomienia, gdy biuro włączy `email` | adresy e-mail personelu, treść wiadomości systemowych i powiadomień |
| Anthropic (USA) | tylko po włączeniu `ai` z dostawcą Anthropic | treść zapytań i dokumentów przetwarzanych przez asystenta; możliwe dane szczególnych kategorii (art. 9 RODO) |
| Resend (USA), newsletter | tylko po włączeniu `newsletter` z dostawcą Resend | odbiorcy i treść newslettera |
| GetResponse | tylko po włączeniu `newsletter` z dostawcą GetResponse | odbiorcy i treść newslettera |
| Usługi push (Google, Mozilla, Apple, Microsoft) | tylko po włączeniu `push` | treść powiadomień |
| Cloudflare | zawsze (strona, Worker, kolejka) | szyfrogramy zgłoszeń i metadane techniczne; Cloudflare widzi adres IP wyborcy, do serwera trafia tylko jego skrót (limity) |

Mistral AI (UE, Francja) — po włączeniu `ai` z dostawcą Mistral AI — dostaje treść zapytań i dokumentów (możliwe dane art. 9 RODO); dostawca z UE, przetwarzanie w UE, więc poza tabelą transferów.

Decyzja o włączeniu funkcji z transferem należy do biura jako administratora danych (panel → Funkcje). Alternatywa dla Resend na później: AWS SES.

## 7. Backup — ryzyka przyjęte świadomie

Jedynym backupem poza serwerem jest wbudowany backup Hetzner (7 dziennych obrazów dysku) plus ręczny eksport posła. Biuro i dostawca przyjęli świadomie:

1. **Kopie nieszyfrowane kluczem biura.** Hetzner ma dostęp do obrazów tak samo jak do dysku serwera.
2. **Ten sam dostawca i to samo konto co serwer.** Przejęcie projektu Hetzner biura albo awaria Hetznera obejmuje serwer i kopie jednocześnie. Kopie można też skasować z tego samego konta — nie ma blokady usuwania.
3. **Brak retencji tygodniowej i miesięcznej.** Najstarsza kopia ma 7 dni; uszkodzenie danych zauważone później nie jest odwracalne z backupu.
4. **Spójność.** Spójność bazy zapewnia `pg_dump` wykonywany 60 min przed oknem backupu; obraz dysku sam w sobie nie jest spójny transakcyjnie.

Środki łagodzące: miesięczny test odtworzenia zrzutu na serwerze, okresowy test na odizolowanym klonie z obrazu Hetzner, ręczny eksport posła przechowywany offline, pakiet odzyskiwania z kluczami danych. Otwarte: szyfrowanie LUKS danych.

## 8. Łańcuch dostaw i repozytoria

- Kod działający na serwerze biura jest publiczny (to repozytorium, AGPL-3.0-only), tak samo aplikacja. Narzędzia wdrożeniowe dostawcy (playbooki, budowanie i publikacja wydań) są prywatne; nie zmieniają tego, co serwer przyjmie — o tym decyduje kod z tego repozytorium (weryfikacja podpisów, kanały, zgoda biura, break-glass).
- Akcje GitHub przypięte po pełnym SHA, obrazy po digest; CI bez sekretów i bez publikacji, workflowy z `permissions: {}` i uprawnieniami per job. Wydanie podpisuje człowiek poza CI: kluczem sprzętowym i kluczem ML-DSA-65 tego samego podpisującego (§9).
- `gitleaks` w pre-commit i w CI.
- **Stan na 2026-11-23:** oba repozytoria są publiczne. Repo aplikacji nie ma jeszcze chronionej gałęzi `main`; w obu repozytoriach nie są jeszcze wymagane podpisane commity, wymagane checki CI ani SHA pinning po stronie GitHuba (sprawdza to `scripts/check-github-settings.sh` w repo dostawcy). Zależności tego repozytorium aktualizuje Renovate wyłącznie przez pull requesty do ręcznego przeglądu; `osv-scanner` i `trivy fs` działają w CI (`.github/workflows/scan.yml`).

## 9. Kryptografia: inwentarz i ryzyka szczątkowe

Cel: dane, które ktoś nagrywa dziś, mają pozostać poufne także wobec przyszłego komputera kwantowego (*harvest now, decrypt later*), a podpisy, od których zależy instalacja kodu, mają być odporne na fałszerstwo. Kontrakt 3 (`docs/CONTRACT.md` §1) przeszedł na mechanizmy hybrydowe bez okresu dwóch formatów. Hybryda trzyma, dopóki trzyma choć jeden składnik: klasyczny (X25519, Ed25519) albo post-kwantowy (ML-KEM-768, ML-DSA-65). Każdy mechanizm ma jedno miejsce w kodzie, więc następna wymiana algorytmu dotyka jednego modułu.

### 9.1 Inwentarz

„Repo dostawcy” = prywatne narzędzia wdrożeniowe; `legatto` = repozytorium aplikacji; pozostałe ścieżki są w tym repozytorium.

| Mechanizm | Algorytm | Punkt wymiany (plik) | Status PQ |
|---|---|---|---|
| Formularz: szyfrowanie treści (przeglądarka) i metadanych (Worker) | XS1: X-Wing (ML-KEM-768 + X25519) → HKDF-SHA256 → ChaCha20-Poly1305; koperta `LGF2` 30 763 B | `legatto`: `packages/public-submission/src/seal.ts`, `SPEC.md`; `worker/src/crypto.ts`; odszyfrowanie `legatto`: `server/intake` (kontener `app`, bez sieci); klucz: credential `legatto-form-key` (seed 32 B) | hybryda PQ |
| Formularz: podpis koperty Workera i self-testu | HS1: Ed25519 ‖ ML-DSA-65, ważny tylko, gdy oba podpisy przechodzą | `worker/src/crypto.ts`; bramka hosta `site-publisher/sbin/legatto_publicsite/envelope.py`, `hs1.py`, `ed25519.py` + `sbin/legatto_pq.py`; `legatto`: `packages/public-submission/src/hybridsig.ts` | hybryda PQ |
| Podpisy wydań: indeks, manifest, promocja, KRL | sshsig `sk-ssh-ed25519` (YubiKey) **i** ML-DSA-65 (`.pqsig`, kontekst = namespace, FIPS 204 bez prehash); principal liczy się tylko z obydwoma | podpis: `release/lib/relcore.py` (`openssl pkeyutl` ≥ 3.5, klucz na stdin); weryfikacja: `updater/legatto_update/sshsig.py`, `pqsig.py`, `sbin/legatto_pq.py`; kotwice `trust/allowed_signers`, `trust/pq_signers` | hybryda PQ (reguła AND) |
| Atestacja canary | sshsig Ed25519, programowy klucz serwera canary (`canary@legatto.pl`) | `legatto-update attest`; `trust/allowed_signers` | klasyczny, świadomie (§9.2) |
| Czarna skrzynka | age 1.4.0, odbiorca `age1pq1…` (stanza `mlkem768x25519`); klucz prywatny pod `age -p` (scrypt) | `sbin/legatto_age.py`, `sbin/legatto-lockdown`; binarka `contract/versions.yml` `legatto_host_binaries.age` | hybryda PQ |
| Pełny eksport, pakiet odzyskiwania | `age -p` (scrypt + ChaCha20-Poly1305); zrzut bazy w locie do efemerycznego odbiorcy `age1pq1…` | `sbin/legatto-export`, `sbin/legatto-recovery-pack`, `sbin/legatto_age.py` | odporne (symetryczne + hybryda) |
| TLS CRM i panelu (Caddy) | TLS 1.3, wymiana kluczy tylko `X25519MLKEM768`; certyfikat Let's Encrypt ECDSA P-384 (lego `EC384`, DNS-01) | `contract/contract.yml` `legatto_tls_curves`; repo dostawcy: rola `proxy` (Caddyfile); `sbin/legatto-acme`; sonda zdrowia z kontenera `app`: `sbin/legatto-stack` | wymiana kluczy: hybryda PQ; uwierzytelnienie: klasyczne (§9.2) |
| SSH do serwera | KEX: `legatto_sshd_kex_preferred` ∩ `ssh -Q kex` serwera (Ubuntu 24.04: `sntrup761x25519-sha512`); logowanie `sk-ssh-ed25519`; klucz hosta `ssh-ed25519` przypięty w inwentarzu | `contract/contract.yml`; repo dostawcy: rola `base` (`sshd_config`), `ansible.cfg`, `deploy.sh` | KEX: hybryda PQ; uwierzytelnienie: klasyczne (§9.2) |
| Tailnet: WireGuard | Tailscale 1.106.4: hybryda ML-KEM-768, gdy **oba** końce mają ≥ 1.106; inaczej klasyczny WireGuard bez sygnału | `contract/versions.yml` (`tailscale`) | hybryda warunkowa (§9.2) |
| Tailnet: płaszczyzna sterowania i `vpn.<domena>` | Noise (X25519) klient ↔ Headscale; TLS Headscale z grupą `X25519MLKEM768` dla klientów, które ją oferują; certyfikat ECDSA P-256 (TLS-ALPN-01) | `contract/versions.yml` (`headscale`); repo dostawcy: rola `headscale` | Noise: klasyczny (§9.2); TLS: hybryda u nowych klientów |
| HTTPS narzędzi hosta: updater, `legatto-health push`, `legatto-cf-bootstrap` | TLS z Pythona i OpenSSL 3.0 Ubuntu 24.04: X25519 | `updater/legatto_update/source.py`, `sbin/legatto-health`, `site-publisher/sbin/legatto_publicsite/cfapi.py` | klasyczny (§9.2) |
| HTTPS kontenerów do usług zewnętrznych (kolejka, Pages, Resend, AI, newsletter) | decydują klient w obrazie i serwer usługi | obrazy aplikacji, proxy egress (bez TLS-inspection) | niegwarantowane |
| Web Push | VAPID ES256 + szyfrowanie treści RFC 8291 (ECDH P-256) | `legatto` (powiadomienia) | klasyczny; treść bez danych osobowych (§9.2) |
| Sesje aplikacji (Supabase) | JWT HS256 (HMAC-SHA256; `JWT_KEYS` puste) | `bundle/compose`, `legatto` | odporne (symetryczne) |
| Mechanizmy symetryczne serwera | hasła panelu `scrypt`; TOTP HMAC-SHA1; łańcuch dziennika audytu SHA-256; `credstore.encrypted` (systemd-creds, AES-256-GCM); klucz pól PII i klucz główny Vault (klucze 256 bit) | `office-console`, `sbin/legatto-audit`, `contract/contract.yml` `legatto_credentials` | odporne (symetryczne, margines 128 bit wobec Grovera) |
| Magazyn sekretów dostawcy (sops) | age, docelowo odbiorcy `age1pq1…` (jeden na inżyniera + zapasowy offline), tożsamość w pęku kluczy maszyny kontrolnej | repo dostawcy (`.sops.yaml` w repo inwentarzy, RUNBOOK §0.2) | hybryda PQ po ceremonii przed pierwszym biurem; stan na 2026-12-06: odbiorca X25519 |
| Plany Ansible i commity | sshsig `sk-ssh-ed25519` | repo dostawcy (`deploy.sh`, `operators.allowed_signers`), GitHub | klasyczny (§9.2) |
| Atestacja pochodzenia CI | Sigstore (Fulcio, ECDSA P-256) | `.github/workflows/release-build.yml` | klasyczny, u dostawcy usługi (§9.2) |
| Centrala monitoringu: dostęp do podglądu | Cloudflare Access, JWT RS256 | repo dostawcy (`vendor/hub`) | klasyczny, u dostawcy usługi (§9.2) |

Test `tests/ops/test_pq_guard.py` pilnuje, żeby kod produkcyjny nie wrócił do mechanizmów sprzed kontraktu 3: sealed box (`crypto_box_seal`), klasyczne klucze age (`age1` + 58 znaków Bech32, `AGE-SECRET-KEY-1`), gołe uzgodnienie X25519 (`x25519.getSharedSecret` i odpowiedniki) i nazwy kluczy LGF1 (`form_x25519`, `selftest_ed25519`). Wyjątki wymagają wpisu z uzasadnieniem na liście w teście.

### 9.2 Ryzyka szczątkowe i wyzwalacze przeglądu

| Ryzyko szczątkowe | Co łagodzi dziś | Wyzwalacz zmiany |
|---|---|---|
| SSH: logowanie, klucze hosta, podpisy planów i commitów (`sk-ssh-ed25519`, `ssh-ed25519`) — OpenSSH i FIDO2 nie mają podpisów PQ | KEX hybrydowy (nagrany ruch nie wystarczy; fałszerstwo wymaga komputera kwantowego w chwili połączenia); SSH tylko w tailnecie i w oknie break-glass otwartym przez biuro | OpenSSH z typem klucza PQ i YubiKey/FIDO2 z ML-DSA; OpenSSH ≥ 9.9 w Ubuntu LTS (`mlkem768x25519-sha256` wybierze się sam z `legatto_sshd_kex_preferred`) |
| Płaszczyzna sterowania Tailscale (Noise X25519) | dane CRM idą przez TLS hybrydowy Caddy niezależnie od tunelu | wydanie Tailscale z PQ w płaszczyźnie sterowania i jego obsługa w Headscale |
| Cichy powrót do klasycznego WireGuard przy kliencie < 1.106 | TLS hybrydowy Caddy chroni CRM i panel; ostrzeżenie `net.tailscale` w weryfikacji dostawcy; wymóg wersji w `docs/ONBOARDING-DEVICE.md` | mechanizm minimalnej wersji klienta w Headscale |
| Certyfikaty ACME (`app.` ECDSA P-384, `vpn.` ECDSA P-256) — uwierzytelnienie, nie poufność | KEX hybrydowy; CAA, logi CT; podszycie wymaga komputera kwantowego w chwili połączenia | certyfikaty PQ w Let's Encrypt i ich obsługa w lego i Headscale |
| HTTPS z narzędzi hosta (OpenSSL 3.0) | treść wydań jest publiczna i podpisana hybrydowo; puls monitoringu bez danych osobowych; tokeny Cloudflare biura mają filtr IP serwera | Ubuntu LTS z OpenSSL ≥ 3.5 na serwerach (wtedy także sonda `legatto-stack probe` może wrócić na hosta) |
| Sigstore/Fulcio, Cloudflare Access RS256, TLS brzegu Cloudflare | atestacja CI jest tylko jednym z porównań przed podpisem; Access chroni podgląd bez danych osobowych | zmiany u dostawców usług |
| Atestacja canary Ed25519 (także zapasowy klucz `canary-b`) | sha256 atestacji przypina podpisany hybrydowo indeks i promocja; atestacja sama niczego nie instaluje | zmiana roli atestacji (np. instalacja bez promocji) |
| Supabase JWT HS256 | algorytm symetryczny, nie wymaga zmiany | — (przegląd przy zmianie uwierzytelnienia aplikacji) |
| Web Push VAPID i RFC 8291 (P-256) | treść powiadomień bez danych osobowych, funkcja domyślnie wyłączona | standard Web Push z PQ w przeglądarkach |
| Własny weryfikator ML-DSA-65 (`sbin/legatto_pq.py`) | wektory NIST ACVP, zgodność z OpenSSL i `@noble/post-quantum`; reguła AND z podpisem klasycznym | błąd lub zmiana FIPS 204 |
| X-Wing jest draftem IETF; `@noble/post-quantum` przed 1.0 | wersja przypięta dokładnie, wektory zamrażają zachowanie; bajt wersji koperty pozwala na `LGF3` | RFC X-Wing; wydanie 1.0 biblioteki |

Przegląd tej sekcji: przy każdej zmianie `contract/versions.yml` i raz na kwartał (sprawdzenie wyzwalaczy i stanu wersji). Ostatni przegląd: 2026-12-06.
