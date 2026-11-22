# Laboratorium OAuth2 — podatności protokołu

Aplikacja **celowo podatna**, przygotowana do nauki klasycznych błędów w implementacji
protokołu OAuth2 (Authorization Code Flow). Zawiera 4 zadania typu CTF — za każdą udaną
eksploatację zdobywasz flagę w formacie `FLAG{...}`, którą zatwierdzasz na stronie zadania.

> ⚠️ Kod służy wyłącznie celom edukacyjnym. Nie używaj żadnego jego fragmentu w produkcji.

Każde zadanie ma trzy poziomy pomocy. Spróbuj najpierw sam na podstawie sekcji **Kontekst**;
jeśli utkniesz, rozwiń **💡 Podpowiedź**; a gdy chcesz zobaczyć gotowe rozwiązanie — **✅ Rozwiązanie**.

---

# Uruchomienie

1. **Zainstaluj Node.js:** wersja **LTS** ze strony [nodejs.org](https://nodejs.org/) (sprawdź w terminalu: `node -v`).
2. **Sklonuj repozytorium i wejdź do katalogu serwera:**
   ```bash
   git clone <adres-repo>.git
   cd oauth2-projekt/podatna_strona
   ```
3. **Uruchom serwer:**
   ```bash
   npm install
   node app
   ```
   Aplikacja nie ma zależności zewnętrznych — `npm install` nic nie pobiera (można go pominąć),
   serwer stoi na wbudowanych modułach Node i działa od razu.
4. Otwórz `http://localhost:3000/` we wbudowanej przeglądarce **Burp Suite** (*Proxy → Open Browser*).
5. Konto testowe: `user1` / `password123` (`user1@agh`).

Na stronie głównej jest **pasek postępu** i **4 kafelki** — każdy otwiera osobne zadanie.
Atak wykonujesz, przechwytując i modyfikując żądania w Burp Suite (*Intercept* lub *Repeater*).

## Jak zaliczyć zadanie

Po udanym ataku zdobywasz flagę `FLAG{...}`. Wróć na stronę zadania, wpisz ją w pole
**„Wpisz flagę"** i zatwierdź — kafelek zrobi się zielony, a pasek postępu wzrośnie.
Postęp jest zapamiętywany per przeglądarka. Chcesz zacząć od zera? Wejdź na `http://localhost:3000/reset`.

---

## Zadanie 1: Manipulacja `redirect_uri` — poziom: łatwy

**Cel:** sprawić, by kod autoryzacyjny (`code`) trafił na endpoint kontrolowany przez
atakującego (`http://localhost:3000/attacker`), mimo że klient `demo-client` ma zarejestrowany
wyłącznie adres powrotu `http://localhost:3000/callback`.

**Kontekst:** w przepływie Authorization Code serwer po zalogowaniu odsyła `code` pod adres
podany w parametrze `redirect_uri`. Zaufanie temu parametrowi bez ścisłej walidacji pozwala
przekierować kod gdzie indziej. Rozpocznij logowanie, przechwyć żądanie `GET /authorize?...`
i przyjrzyj się, jak serwer traktuje `redirect_uri`.

<details>
<summary>💡 Podpowiedź</summary>

Sprawdź, czy serwer naprawdę porównuje **cały** zarejestrowany adres, czy tylko jego część.
Co się stanie, gdy zostawisz ten sam host i port, ale zmienisz samą **ścieżkę**?
</details>

<details>
<summary>✅ Rozwiązanie</summary>

Serwer waliduje `redirect_uri` wyłącznie po **origin** (host + port), nie sprawdzając ścieżki.
Wystarczy podmienić ścieżkę na dowolną na tym samym hoście. W przechwyconym `GET /authorize`
zmień `redirect_uri` z `.../callback` na `.../attacker`:

```
GET /authorize?response_type=code&client_id=demo-client&redirect_uri=http://localhost:3000/attacker&scope=profile&state=xyz
```

Prześlij dalej (*Forward*). Serwer przekieruje przeglądarkę na `/attacker?code=AC-...`, a endpoint
atakującego wyświetli **`FLAG{oauth_redirect_uri_bypass}`**.

> To samo można zrobić bez Burpa — wystarczy ręcznie zmienić `redirect_uri` w pasku adresu przeglądarki.
</details>

---

## Zadanie 2: Eskalacja uprawnień przez `scope` — poziom: łatwy / średni

**Cel:** jako zwykły `user1` uzyskać dostęp do `GET /admin`, który wymaga tokenu z zakresem `admin`.

**Kontekst:** `scope` określa zakres uprawnień tokenu. To serwer autoryzacji decyduje, jaki
zakres zostaje nadany — token endpoint nie powinien pozwolić klientowi wyjść poza ten zakres.
Zaloguj się jako `user1`, rozpocznij logowanie (dostajesz `scope=profile`) i przechwyć żądanie
`POST /token`, którym klient na stronie `/callback` wymienia kod na token.

<details>
<summary>💡 Podpowiedź</summary>

Zwróć uwagę na pole `scope` w ciele `POST /token`. Czy serwer sprawdza, że żądany zakres
zgadza się z tym, co nadano przy autoryzacji? Spróbuj zmienić to pole przed wysłaniem.
Dostęp do `/admin` zależy wyłącznie od zakresu w tokenie.
</details>

<details>
<summary>✅ Rozwiązanie</summary>

Token endpoint kopiuje `scope` z żądania klienta i **nie porównuje** go z zakresem faktycznie
nadanym przy autoryzacji. W przechwyconym `POST /token` dopisz `scope` z uprawnieniem `admin`
(pamiętaj o przecinku po linii wyżej):

```json
{
  "grant_type": "authorization_code",
  "client_id": "demo-client",
  "code": "AC-...",
  "redirect_uri": "http://localhost:3000/callback",
  "scope": "profile admin"
}
```

Odpowiedź będzie miała `"scope": "profile admin"` i `access_token` (`AT-...`). Otwórz z nim panel
admina (autoryzuje wyłącznie po `scope`, nie po realnej roli):

```
http://localhost:3000/admin?token=AT-...
```

Zobaczysz tabelę użytkowników i **`FLAG{oauth_scope_escalation}`**.
</details>

---

## Zadanie 3: Obejście PKCE — poziom: średni

**Cel:** wymienić przechwycony kod autoryzacyjny (z przepływu zabezpieczonego PKCE) na token,
**nie znając** wartości `code_verifier`.

**Kontekst:** PKCE chroni przed użyciem przechwyconego kodu — klient przy autoryzacji wysyła
`code_challenge`, a przy wymianie kodu musi udowodnić znajomość pasującego `code_verifier`.
Na stronie zadania dostajesz przechwycony `code`, ale verifiera nie znasz (zna go tylko legalny
klient). Spróbuj mimo to wymienić kod na token w `POST /token`.

<details>
<summary>💡 Podpowiedź</summary>

Zastanów się, co robi serwer, gdy w żądaniu `POST /token` **w ogóle brakuje** pola
`code_verifier`. Czy weryfikacja `code_challenge` jest wtedy nadal wykonywana?
</details>

<details>
<summary>✅ Rozwiązanie</summary>

Serwer weryfikuje PKCE **tylko wtedy, gdy** w żądaniu obecne jest pole `code_verifier`.
Jeśli je pominąć, weryfikacja `code_challenge` jest całkowicie pomijana. Wyślij `POST /token`
z przechwyconym kodem i **bez** `code_verifier`:

```json
{
  "grant_type": "authorization_code",
  "client_id": "demo-client",
  "code": "AC-...(kod ze strony Zadania 3)...",
  "redirect_uri": "http://localhost:3000/callback"
}
```

Token endpoint zwróci token oraz **`FLAG{oauth_pkce_bypass}`** bezpośrednio w odpowiedzi.
(Poprawny serwer wymusza PKCE dla klientów publicznych — brak `code_verifier` musi oznaczać
odrzucenie żądania.)
</details>

---

## Zadanie 4: Replay kodu autoryzacyjnego — poziom: trudny

**Cel:** użyć ponownie przechwyconego, **już wykorzystanego** kodu administratora, zdobyć jego
token i odczytać ukryte dane konta `admin@agh`.

**Kontekst:** kod autoryzacyjny powinien być **jednorazowy**, krótkotrwały i powiązany z klientem —
po pierwszym użyciu serwer musi go unieważnić. Na stronie zadania dostajesz kod administratora,
który „wyciekł z logów" i był już raz wymieniony przez prawdziwego klienta. Spróbuj go mimo to
wymienić na token i odczytać dane admina z `GET /userinfo`.

<details>
<summary>💡 Podpowiedź</summary>

Sprawdź, czy serwer w ogóle unieważnia kody po użyciu. Jeśli nie — przechwycony kod admina
nadal zadziała. Token admina pozwoli odczytać jego `/userinfo`, gdzie ukryta jest flaga.
</details>

<details>
<summary>✅ Rozwiązanie</summary>

Serwer **nie unieważnia** kodów po użyciu (brak jednorazowości) i nie wiąże kodu z klientem.
Mimo że kod był już wykorzystany, token endpoint ponownie go akceptuje:

```json
{
  "grant_type": "authorization_code",
  "client_id": "demo-client",
  "code": "AC-...(kod admina ze strony Zadania 4)...",
  "redirect_uri": "http://localhost:3000/callback"
}
```

Otrzymasz `access_token` administratora (zakres `profile admin`). Odczytaj nim dane admina:

```
http://localhost:3000/userinfo?token=AT-...
```

(lub w Repeaterze `GET /userinfo` z nagłówkiem `Authorization: Bearer AT-...`).
W danych admina, w polu `secret`, znajduje się **`FLAG{oauth_code_replay}`**.
</details>

---

## Rozwiązywanie problemów

- **`invalid_grant` przy `POST /token`** — kod wygasł lub został zużyty w międzyczasie. Odśwież
  stronę zadania (dla Zad. 3 i 4 generuje się wtedy nowy `code`) albo w Zad. 2 kliknij ponownie
  *Rozpocznij logowanie* i złap świeże żądanie.
- **Niepoprawna flaga przy zatwierdzaniu** — skopiuj całą wartość razem z `FLAG{` i `}`.
- **Chcę zacząć od nowa** — `http://localhost:3000/reset` czyści postęp.

---

## Podsumowanie podatności i zabezpieczeń

| Zadanie | Podatność | Poprawne zabezpieczenie |
|--------|-----------|-------------------------|
| 1 | Walidacja `redirect_uri` tylko po origin (bez ścieżki) | Dokładne, pełne dopasowanie zarejestrowanego URI (łącznie ze ścieżką) |
| 2 | `scope` z żądania klienta nadpisuje nadany zakres | Token endpoint wydaje token wyłącznie w granicach zakresu nadanego przy autoryzacji |
| 3 | PKCE opcjonalne (pomijane bez `code_verifier`) | Wymuszenie PKCE dla klientów publicznych; brak `code_verifier` ⇒ odrzucenie |
| 4 | Kody wielokrotnego użytku, niepowiązane z klientem | Kody jednorazowe, krótki TTL, powiązane z `client_id` i `redirect_uri` |

Każda flaga jest wydawana dopiero po **faktycznej** eksploatacji (serwer wykrywa skuteczny atak),
a nie leży w kodzie do odczytania.
