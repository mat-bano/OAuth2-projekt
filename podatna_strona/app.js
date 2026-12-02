/*
 * ============================================================================
 *  PODATNA APLIKACJA OAuth2 — laboratorium (celowo niebezpieczna!)
 * ============================================================================
 *  Projekt edukacyjny: 4 zadania CTF pokazujące klasyczne podatnosci OAuth2.
 *  URUCHOMIENIE:  node app      ->  http://localhost:3000/
 *  Zero zaleznosci zewnetrznych (tylko wbudowane moduly Node).
 *
 *  Kazda podatnosc jest oznaczona komentarzem:  // PODATNOSC (Zadanie N)
 *  NIE uzywac zadnego fragmentu tego kodu w produkcji.
 * ============================================================================
 */

const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = 3000;
const BASE = `http://localhost:${PORT}`;

// ---------------------------------------------------------------------------
//  Dane w pamieci (resetowane przy restarcie serwera)
// ---------------------------------------------------------------------------

const USERS = {
  user1: {
    username: 'user1',
    password: 'password123',
    email: 'user1@agh',
    role: 'user',
    scope: 'profile',                 // realnie nadane uprawnienia zwyklego usera
    profile: { name: 'Jan Kowalski', department: 'Studenci' },
    secret: null,
  },
  admin: {
    username: 'admin',
    password: crypto.randomBytes(16).toString('hex'), // hasla admina nikt nie zna
    email: 'admin@agh',
    role: 'admin',
    scope: 'profile admin',
    profile: { name: 'Administrator', department: 'IT' },
    // sekret widoczny dopiero po przejeciu tokenu admina (Zadanie 4)
    secret: 'FLAG{oauth_code_replay}',
  },
};

// Zarejestrowany klient OAuth (publiczny -> powinien wymagac PKCE)
const CLIENTS = {
  'demo-client': {
    client_id: 'demo-client',
    public: true,
    // poprawny, zarejestrowany redirect_uri:
    redirect_uris: [`${BASE}/callback`],
  },
};

// Magazyny tokenow i kodow
const authCodes = new Map();   // code -> { username, clientId, redirectUri, scope, challenge, method, used }
const accessTokens = new Map(); // token -> { username, scope }
const sessions = new Map();     // sid -> username  (sesja logowania na serwerze autoryzacji)
const progress = new Map();      // pid -> Set(numery zaliczonych zadan)

// Flagi
const FLAGS = {
  task1: 'FLAG{oauth_redirect_uri_bypass}',
  task2: 'FLAG{oauth_scope_escalation}',
  task3: 'FLAG{oauth_pkce_bypass}',
  task4: 'FLAG{oauth_code_replay}',
};

// ---------------------------------------------------------------------------
//  Pomocnicze
// ---------------------------------------------------------------------------

const rnd = (n = 24) => crypto.randomBytes(n).toString('hex');

function send(res, status, body, headers = {}) {
  const base = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' };
  res.writeHead(status, { ...base, ...headers });
  res.end(body);
}
function json(res, status, obj, headers = {}) {
  send(res, status, JSON.stringify(obj, null, 2), { 'Content-Type': 'application/json; charset=utf-8', ...headers });
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((c) => {
    const i = c.indexOf('=');
    if (i > -1) out[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim());
  });
  return out;
}

function currentUser(req) {
  const sid = parseCookies(req).sid;
  const username = sid && sessions.get(sid);
  return username ? USERS[username] : null;
}

// Postep gracza: identyfikowany ciasteczkiem "pid". Zwraca {pid, setCookie}.
function ensurePid(req) {
  let pid = parseCookies(req).pid;
  let setCookie = null;
  if (!pid) { pid = rnd(12); setCookie = `pid=${pid}; Path=/`; }
  if (!progress.has(pid)) progress.set(pid, new Set());
  return { pid, setCookie };
}
const isSolved = (pid, n) => progress.get(pid)?.has(n);
const solvedCount = (pid) => progress.get(pid)?.size || 0;

// Czyta cialo zadania. Obsluguje JSON oraz application/x-www-form-urlencoded.
function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    req.on('data', (c) => (data += c));
    req.on('end', () => {
      const ct = (req.headers['content-type'] || '').toLowerCase();
      if (ct.includes('application/json')) {
        try { return resolve(JSON.parse(data || '{}')); } catch { return resolve({}); }
      }
      const obj = {};
      new URLSearchParams(data).forEach((v, k) => (obj[k] = v));
      resolve(obj);
    });
  });
}

// PKCE: S256
function s256(verifier) {
  return crypto.createHash('sha256').update(verifier).digest('base64url');
}

// ---------------------------------------------------------------------------
//  Warstwa widokow (prosty, spojny styl)
// ---------------------------------------------------------------------------

const layout = (title, bodyHtml) => `<!doctype html>
<html lang="pl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title}</title>
<style>
  :root{--bg:#0f1220;--card:#1a1f35;--ink:#e8ecf5;--muted:#9aa6c3;--acc:#6ea8fe;--ok:#4ade80}
  *{box-sizing:border-box} body{margin:0;background:var(--bg);color:var(--ink);
    font-family:system-ui,Segoe UI,Roboto,sans-serif;line-height:1.5}
  a{color:var(--acc)} .wrap{max-width:900px;margin:0 auto;padding:32px 20px}
  h1{font-size:1.6rem;margin:0 0 4px} .sub{color:var(--muted);margin:0 0 28px}
  .grid{display:grid;grid-template-columns:repeat(2,1fr);gap:18px}
  .box{display:block;background:var(--card);border:1px solid #2a3252;border-radius:14px;
    padding:20px;text-decoration:none;color:inherit;transition:.15s}
  .box:hover{border-color:var(--acc);transform:translateY(-2px)}
  .box h3{margin:0 0 6px;font-size:1.1rem}
  .box p{margin:0 0 12px;color:var(--muted);font-size:.92rem}
  .tag{display:inline-block;font-size:.72rem;padding:3px 9px;border-radius:999px;font-weight:600}
  .easy{background:#14351f;color:#7ee2a3} .med{background:#35300f;color:#e9cf6a}
  .hard{background:#3a1620;color:#f09aa8}
  .card{background:var(--card);border:1px solid #2a3252;border-radius:14px;padding:22px;margin:18px 0}
  code,pre{background:#0b0e1a;border:1px solid #232a44;border-radius:8px}
  code{padding:2px 6px} pre{padding:14px;overflow:auto}
  .btn{display:inline-block;background:var(--acc);color:#07122b;font-weight:700;
    padding:10px 16px;border-radius:10px;text-decoration:none;border:0;cursor:pointer}
  .btn.sec{background:#283257;color:var(--ink)}
  input{background:#0b0e1a;border:1px solid #232a44;color:var(--ink);padding:9px 11px;border-radius:8px}
  label{display:block;margin:10px 0 4px;color:var(--muted);font-size:.9rem}
  .flag{color:var(--ok);font-weight:800} .muted{color:var(--muted)}
  .nav{margin-bottom:20px} .nav a{margin-right:14px;font-size:.9rem}
  .box.done{border-color:#2a6b45;background:#13261c}
  .done-badge{float:right;color:var(--ok);font-weight:800;font-size:.85rem}
  .progress{margin:0 0 24px} .progress .lbl{display:flex;justify-content:space-between;
    color:var(--muted);font-size:.85rem;margin-bottom:6px}
  .bar{height:10px;background:#0b0e1a;border:1px solid #232a44;border-radius:999px;overflow:hidden}
  .bar>i{display:block;height:100%;background:linear-gradient(90deg,#4ade80,#6ea8fe);transition:width .4s}
  .ok-banner{background:#13261c;border:1px solid #2a6b45;border-radius:14px;padding:16px 20px;margin:0 0 18px}
  .err{color:#f09aa8;font-size:.9rem;margin:8px 0 0}
  footer{color:var(--muted);font-size:.8rem;margin-top:40px;border-top:1px solid #222a45;padding-top:14px}
</style></head><body><div class="wrap">${bodyHtml}
<footer>Laboratorium OAuth2 &middot; aplikacja celowo podatna &middot; kontakt administratora: admin@agh</footer>
</div></body></html>`;

function hubPage(req, pid) {
  const u = currentUser(req);
  const whoami = u
    ? `Zalogowano jako <b>${u.username}</b> (${u.role}) &middot; <a href="/logout">wyloguj</a>`
    : `Niezalogowany &middot; <a href="/login">zaloguj</a>`;
  const done = solvedCount(pid);
  const pct = Math.round((done / 4) * 100);
  const bar = `
    <div class="progress">
      <div class="lbl"><span>Postęp</span><span>${done} / 4 zadań${done === 4 ? ' — ukończono! 🏆' : ''}</span></div>
      <div class="bar"><i style="width:${pct}%"></i></div>
    </div>`;
  const box = (n, title, desc, diff, diffLabel) => {
    const solved = isSolved(pid, n);
    return `
    <a class="box ${solved ? 'done' : ''}" href="/task/${n}">
      <span class="tag ${diff}">${diffLabel}</span>
      ${solved ? '<span class="done-badge">✅ Zrobione</span>' : ''}
      <h3>Zadanie ${n}: ${title}</h3>
      <p>${desc}</p>
      <span class="btn sec">${solved ? 'Zobacz flagę →' : 'Otwórz zadanie →'}</span>
    </a>`;
  };
  return layout('OAuth2 — Laboratorium', `
    <h1>OAuth2 — Laboratorium podatności</h1>
    <p class="sub">${whoami}</p>
    ${bar}
    <div class="grid">
      ${box(1, 'Manipulacja redirect_uri',
        'Serwer autoryzacji źle weryfikuje adres powrotu. Przechwyć kod autoryzacyjny na własny endpoint.',
        'easy', 'Łatwe')}
      ${box(2, 'Eskalacja uprawnień (scope)',
        'Token endpoint ufa zakresowi (scope) przesłanemu przez klienta. Zdobądź dostęp do panelu admina.',
        'easy', 'Łatwe / Średnie')}
      ${box(3, 'Obejście PKCE',
        'PKCE jest tylko opcjonalne. Wymień przechwycony kod na token bez znajomości code_verifier.',
        'med', 'Średnie')}
      ${box(4, 'Replay kodu autoryzacyjnego',
        'Kody nie są jednorazowe. Użyj ponownie przechwyconego kodu administratora i wykradnij jego dane.',
        'hard', 'Trudne')}
    </div>
    <div class="card">
      <b>Jak pracować:</b> otwórz tę stronę w przeglądarce <b>Burp Suite</b> (<i>Open Browser</i>),
      włącz <i>Intercept</i> i modyfikuj żądania zgodnie z opisem każdego zadania.
      Konto testowe: <code>user1 / password123</code>.
    </div>`);
}

function navBar() {
  return `<div class="nav"><a href="/">← Strona główna</a></div>`;
}

// ---------------------------------------------------------------------------
//  Strony zadan
// ---------------------------------------------------------------------------

// Sekcja z flaga: formularz zatwierdzania lub zielony baner po zaliczeniu.
function flagSection(n, pid, err) {
  if (isSolved(pid, n)) {
    return `<div class="ok-banner">
      <h3 style="margin:0 0 6px">✅ Zadanie ${n} zaliczone</h3>
      <p class="flag" style="margin:0">${FLAGS['task' + n]}</p>
    </div>`;
  }
  return `<div class="card">
    <form method="POST" action="/solve">
      <input type="hidden" name="task" value="${n}">
      <label>Zdobyłeś flagę? Wpisz ją, aby zaliczyć zadanie:</label>
      <input name="flag" placeholder="FLAG{...}" style="width:min(360px,100%)" autocomplete="off">
      <button class="btn" type="submit" style="margin-left:8px">Zatwierdź</button>
      ${err ? '<p class="err">Niepoprawna flaga — spróbuj ponownie.</p>' : ''}
    </form>
  </div>`;
}

function taskPage(n, req, pid) {
  const err = new URL(req.url, BASE).searchParams.get('e');
  if (n === 1) {
    const authUrl = `/authorize?response_type=code&client_id=demo-client`
      + `&redirect_uri=${encodeURIComponent(BASE + '/callback')}`
      + `&scope=profile&state=${rnd(8)}`;
    return layout('Zadanie 1', `${navBar()}
      <h1>Zadanie 1: Manipulacja <code>redirect_uri</code></h1>
      <span class="tag easy">Łatwe</span>
      <div class="card">
        <p><b>Cel:</b> sprawić, by kod autoryzacyjny (<code>code</code>) trafił na endpoint
        kontrolowany przez atakującego: <code>${BASE}/attacker</code> — mimo że klient
        ma zarejestrowany wyłącznie <code>${BASE}/callback</code>.</p>
        <ol>
          <li>Kliknij <b>Rozpocznij logowanie</b> (standardowy flow Authorization Code).</li>
          <li>W Burpie przechwyć żądanie <code>GET /authorize?...</code>.</li>
          <li>Podmień parametr <code>redirect_uri</code> i prześlij dalej.</li>
          <li>Jeśli serwer zaakceptuje adres — kod wyląduje na stronie atakującego, która zwróci flagę.</li>
        </ol>
        <a class="btn" href="${authUrl}">Rozpocznij logowanie</a>
        <p class="muted" style="margin-top:14px">Podpowiedź: walidacja adresu powrotu po stronie serwera
        jest zbyt luźna — sprawdza mniej, niż powinna.</p>
      </div>
      ${flagSection(n, pid, err)}`);
  }
  if (n === 2) {
    const authUrl = `/authorize?response_type=code&client_id=demo-client`
      + `&redirect_uri=${encodeURIComponent(BASE + '/callback')}`
      + `&scope=profile&state=${rnd(8)}`;
    return layout('Zadanie 2', `${navBar()}
      <h1>Zadanie 2: Eskalacja uprawnień (<code>scope</code>)</h1>
      <span class="tag med">Łatwe / Średnie</span>
      <div class="card">
        <p><b>Cel:</b> jako <code>user1</code> uzyskać dostęp do <code>GET /admin</code>,
        który wymaga tokenu z zakresem <code>admin</code>.</p>
        <ol>
          <li>Zaloguj się jako <code>user1 / password123</code> i rozpocznij logowanie (otrzymasz <code>scope=profile</code>).</li>
          <li>Na stronie <code>/callback</code> klient wymienia kod na token (<code>POST /token</code>).</li>
          <li>Przechwyć <code>POST /token</code> w Burpie i zmodyfikuj przesyłany <code>scope</code>.</li>
          <li>Z nowym tokenem otwórz <code>${BASE}/admin</code>.</li>
        </ol>
        <a class="btn" href="${authUrl}">Rozpocznij logowanie</a>
        <p class="muted" style="margin-top:14px">Podpowiedź: token endpoint nie porównuje żądanego
        zakresu z tym, co faktycznie nadano przy autoryzacji.</p>
      </div>
      ${flagSection(n, pid, err)}`);
  }
  if (n === 3) {
    // Serwer odgrywa krok autoryzacji "ofiary" z PKCE (S256) i pokazuje tylko przechwycony code.
    const verifier = rnd(32);
    const code = 'AC-' + rnd(16);
    authCodes.set(code, {
      username: 'user1', clientId: 'demo-client', redirectUri: `${BASE}/callback`,
      scope: 'profile', challenge: s256(verifier), method: 'S256', used: false,
    });
    return layout('Zadanie 3', `${navBar()}
      <h1>Zadanie 3: Obejście PKCE</h1>
      <span class="tag med">Średnie</span>
      <div class="card">
        <p><b>Scenariusz:</b> przechwyciłeś kod autoryzacyjny z przepływu zabezpieczonego PKCE,
        ale <u>nie znasz</u> wartości <code>code_verifier</code> (zna ją tylko legalny klient).</p>
        <p>Przechwycony kod:</p>
        <pre>${code}</pre>
        <p><b>Cel:</b> wymień ten kod na token w <code>POST /token</code> — mimo braku <code>code_verifier</code>.</p>
        <p>Przykładowe żądanie (zmodyfikuj w Burp Repeater):</p>
        <pre>POST /token HTTP/1.1
Host: localhost:3000
Content-Type: application/json

{
  "grant_type": "authorization_code",
  "client_id": "demo-client",
  "code": "${code}",
  "redirect_uri": "${BASE}/callback"
}</pre>
        <p class="muted">Podpowiedź: zastanów się, co robi serwer, gdy w żądaniu <b>brakuje</b>
        pola <code>code_verifier</code>.</p>
      </div>
      ${flagSection(n, pid, err)}`);
  }
  if (n === 4) {
    // "Przechwycony" kod administratora — oznaczony jako juz uzyty (powinien byc odrzucony).
    const code = 'AC-' + rnd(16);
    authCodes.set(code, {
      username: 'admin', clientId: 'demo-client', redirectUri: `${BASE}/callback`,
      scope: 'profile admin', challenge: null, method: null, used: true, // juz raz wykorzystany
      labTask4: true,
    });
    return layout('Zadanie 4', `${navBar()}
      <h1>Zadanie 4: Replay kodu autoryzacyjnego</h1>
      <span class="tag hard">Trudne</span>
      <div class="card">
        <p><b>Scenariusz:</b> z logów serwera wyciekł kod autoryzacyjny konta
        <code>admin@agh</code>. Został on już raz wymieniony przez prawdziwego klienta —
        poprawny serwer powinien go teraz odrzucić.</p>
        <p>Przechwycony kod administratora:</p>
        <pre>${code}</pre>
        <p><b>Cel:</b> wymień ten (już użyty) kod na token administratora i odczytaj jego
        dane z <code>GET /userinfo</code>. W danych admina ukryta jest flaga.</p>
        <pre>POST /token HTTP/1.1
Host: localhost:3000
Content-Type: application/json

{
  "grant_type": "authorization_code",
  "client_id": "demo-client",
  "code": "${code}",
  "redirect_uri": "${BASE}/callback"
}</pre>
        <p class="muted">Podpowiedź: sprawdź, czy serwer w ogóle unieważnia kody po użyciu.</p>
      </div>
      ${flagSection(n, pid, err)}`);
  }
  return layout('404', `${navBar()}<h1>Nie ma takiego zadania.</h1>`);
}

// ---------------------------------------------------------------------------
//  Serwer
// ---------------------------------------------------------------------------

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, BASE);
  const path = u.pathname;
  const q = u.searchParams;

  // --- Strona glowna i zadania ---
  if (req.method === 'GET' && path === '/') {
    const { pid, setCookie } = ensurePid(req);
    return send(res, 200, hubPage(req, pid), setCookie ? { 'Set-Cookie': setCookie } : {});
  }
  if (req.method === 'GET' && /^\/task\/[1-4]$/.test(path)) {
    const { pid, setCookie } = ensurePid(req);
    return send(res, 200, taskPage(Number(path.split('/')[2]), req, pid),
      setCookie ? { 'Set-Cookie': setCookie } : {});
  }

  // --- Zatwierdzanie flagi (oznacza zadanie jako zaliczone) ---
  if (req.method === 'POST' && path === '/solve') {
    const { pid, setCookie } = ensurePid(req);
    const b = await readBody(req);
    const n = Number(b.task);
    const flag = String(b.flag || '').trim();
    const headers = setCookie ? { 'Set-Cookie': setCookie } : {};
    if (n >= 1 && n <= 4 && flag === FLAGS['task' + n]) {
      progress.get(pid).add(n);
      return send(res, 302, '', { ...headers, Location: `/task/${n}` });
    }
    return send(res, 302, '', { ...headers, Location: `/task/${n}?e=1` });
  }

  // --- Reset postepu (przydatne przy demonstracji) ---
  if (req.method === 'GET' && path === '/reset') {
    const { pid, setCookie } = ensurePid(req);
    progress.set(pid, new Set());
    return send(res, 302, '', { ...(setCookie ? { 'Set-Cookie': setCookie } : {}), Location: '/' });
  }

  // --- Logowanie (sesja na serwerze autoryzacji) ---
  if (path === '/login') {
    if (req.method === 'GET') {
      const back = q.get('back') || '/';
      return send(res, 200, layout('Logowanie', `${navBar()}
        <h1>Logowanie</h1>
        <div class="card">
          <form method="POST" action="/login">
            <input type="hidden" name="back" value="${back.replace(/"/g, '&quot;')}">
            <label>Nazwa użytkownika</label>
            <input name="username" value="user1" autofocus>
            <label>Hasło</label>
            <input name="password" type="password" value="password123">
            <div style="margin-top:16px"><button class="btn" type="submit">Zaloguj</button></div>
          </form>
          <p class="muted" style="margin-top:12px">Konto testowe: <code>user1 / password123</code></p>
        </div>`));
    }
    if (req.method === 'POST') {
      const b = await readBody(req);
      const user = USERS[b.username];
      if (user && user.password === b.password) {
        const sid = rnd(16);
        sessions.set(sid, user.username);
        const back = typeof b.back === 'string' && b.back.startsWith('/') ? b.back : '/';
        return send(res, 302, '', { 'Set-Cookie': `sid=${sid}; Path=/; HttpOnly`, Location: back });
      }
      return send(res, 401, layout('Błąd', `${navBar()}<h1>Błędne dane logowania.</h1>
        <p><a href="/login">Spróbuj ponownie</a></p>`));
    }
  }
  if (req.method === 'GET' && path === '/logout') {
    const sid = parseCookies(req).sid;
    if (sid) sessions.delete(sid);
    return send(res, 302, '', { 'Set-Cookie': 'sid=; Path=/; Max-Age=0', Location: '/' });
  }

  // --- Authorization endpoint ---
  if (req.method === 'GET' && path === '/authorize') {
    const clientId = q.get('client_id');
    const redirectUri = q.get('redirect_uri') || '';
    const scope = q.get('scope') || 'profile';
    const state = q.get('state') || '';
    const challenge = q.get('code_challenge') || null;
    const method = q.get('code_challenge_method') || null;

    const client = CLIENTS[clientId];
    if (!client) return send(res, 400, layout('Błąd', '<h1>Nieznany client_id</h1>'));

    // Wymusza zalogowanie
    const user = currentUser(req);
    if (!user) {
      const back = '/authorize' + u.search;
      return send(res, 302, '', { Location: '/login?back=' + encodeURIComponent(back) });
    }

    // PODATNOSC (Zadanie 1): walidacja redirect_uri sprawdza TYLKO origin (host),
    // a nie pelny zarejestrowany adres. Dowolna sciezka na localhost:3000 przechodzi,
    // wiec np. http://localhost:3000/attacker zostanie zaakceptowany.
    let okRedirect = false;
    try {
      const reg = new URL(client.redirect_uris[0]);
      const got = new URL(redirectUri);
      okRedirect = (got.origin === reg.origin); // <-- BLAD: brak porownania sciezki
    } catch { okRedirect = false; }
    if (!okRedirect) {
      return send(res, 400, layout('Błąd', `${navBar()}<h1>Niedozwolony redirect_uri</h1>`));
    }

    // Wydanie kodu (auto-consent dla uproszczenia laba)
    const code = 'AC-' + rnd(16);
    authCodes.set(code, {
      username: user.username, clientId, redirectUri,
      scope,                      // zakres zadany przy autoryzacji
      challenge, method, used: false,
    });
    const loc = redirectUri + (redirectUri.includes('?') ? '&' : '?')
      + 'code=' + encodeURIComponent(code)
      + (state ? '&state=' + encodeURIComponent(state) : '');
    return send(res, 302, '', { Location: loc });
  }

  // --- Token endpoint ---
  if (req.method === 'POST' && path === '/token') {
    const b = await readBody(req);
    const code = b.code;
    const rec = code && authCodes.get(code);
    if (!rec) return json(res, 400, { error: 'invalid_grant', error_description: 'nieznany code' });

    // PODATNOSC (Zadanie 4): brak kontroli jednorazowosci kodu.
    // Poprawny serwer powinien odrzucic kod, ktory ma used=true. Ten na to pozwala.
    const wasReplay = rec.labTask4 === true;

    // PODATNOSC (Zadanie 3): PKCE weryfikowane tylko, gdy w zadaniu jest code_verifier.
    // Jesli klient (tu: atakujacy) pominie code_verifier, serwer NIE sprawdza challenge.
    if (rec.challenge && b.code_verifier) {
      const calc = rec.method === 'plain' ? b.code_verifier : s256(b.code_verifier);
      if (calc !== rec.challenge) {
        return json(res, 400, { error: 'invalid_grant', error_description: 'bledny code_verifier' });
      }
    }
    // (gdy rec.challenge istnieje, a code_verifier NIE zostal podany -> brak weryfikacji = podatnosc)

    // PODATNOSC (Zadanie 2): scope brany z zadania klienta i NIE porownywany z tym,
    // co faktycznie nadano przy autoryzacji. Klient moze "podniesc" sobie uprawnienia.
    const grantedScope = (typeof b.scope === 'string' && b.scope.length) ? b.scope : rec.scope;

    rec.used = true; // oznaczamy (ale i tak akceptujemy ponownie -> patrz Zadanie 4)

    const token = 'AT-' + rnd(20);
    accessTokens.set(token, { username: rec.username, scope: grantedScope });

    const out = {
      access_token: token,
      token_type: 'Bearer',
      scope: grantedScope,
      expires_in: 3600,
    };
    // Sygnal dydaktyczny dla Zadania 3: kod z PKCE wymieniony bez weryfikatora.
    if (rec.challenge && !b.code_verifier) {
      out.note = 'PKCE nie zostalo wymuszone — kod przyjety bez code_verifier.';
      out.flag = FLAGS.task3;
    }
    // Sygnal dydaktyczny dla Zadania 4: wymiana juz uzytego kodu sie powiodla.
    if (wasReplay) {
      out.note = 'Kod byl juz uzyty, a mimo to zostal przyjety (brak jednorazowosci).';
    }
    return json(res, 200, out);
  }

  // --- Demo klient: callback ---
  // Wymiana kodu na token odbywa sie PO STRONIE PRZEGLADARKI (fetch POST /token),
  // dzieki czemu w Burpie mozna to zadanie przechwycic i zmodyfikowac (Zadanie 2).
  if (req.method === 'GET' && path === '/callback') {
    const code = q.get('code');
    if (!code) return send(res, 400, layout('Callback', `${navBar()}<h1>Brak parametru code</h1>`));
    return send(res, 200, layout('Callback', `${navBar()}
      <h1>Odebrano kod autoryzacyjny</h1>
      <div class="card">
        <p>Otrzymany <code>code</code>: <code>${escapeHtml(code)}</code></p>
        <p>Klient wymienia kod na token żądaniem <code>POST /token</code>. Odpowiedź:</p>
        <pre id="out">wysyłanie POST /token ...</pre>
        <div id="links"></div>
        <p class="muted">Zadanie 2: przechwyć to żądanie <code>POST /token</code> w Burpie
        (Intercept) i dopisz w ciele <code>"scope": "profile admin"</code>.</p>
      </div>
      <script>
      (async () => {
        const body = {
          grant_type: 'authorization_code',
          client_id: 'demo-client',
          code: ${JSON.stringify(code)},
          redirect_uri: '${BASE}/callback'
        };
        try {
          const r = await fetch('/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
          });
          const data = await r.json();
          document.getElementById('out').textContent = JSON.stringify(data, null, 2);
          if (data.access_token) {
            document.getElementById('links').innerHTML =
              '<a class="btn" href="/admin?token=' + data.access_token + '">Otwórz /admin</a> ' +
              '<a class="btn sec" href="/userinfo?token=' + data.access_token + '">Zobacz /userinfo</a>';
          }
        } catch (e) {
          document.getElementById('out').textContent = 'Blad: ' + e;
        }
      })();
      </script>`));
  }

  // --- Endpoint "atakujacego" (Zadanie 1): przechwytuje code ---
  if (req.method === 'GET' && path === '/attacker') {
    const code = q.get('code');
    const rec = code && authCodes.get(code);
    if (rec) {
      // Udalo sie przekierowac prawdziwy kod poza zarejestrowany adres -> flaga.
      return send(res, 200, layout('attacker.evil', `${navBar()}
        <h1>🎯 Serwer atakującego przechwycił kod!</h1>
        <div class="card">
          <p>Odebrany <code>code</code>: <code>${escapeHtml(code)}</code></p>
          <p>To dowód, że <code>redirect_uri</code> nie był poprawnie walidowany.</p>
          <p class="flag">${FLAGS.task1}</p>
        </div>`));
    }
    return send(res, 200, layout('attacker.evil', `${navBar()}
      <h1>Serwer atakującego</h1>
      <div class="card"><p>Nie odebrano prawidłowego kodu. (param <code>?code=</code> pusty lub nieznany)</p></div>`));
  }

  // --- Resource server: /userinfo ---
  if (req.method === 'GET' && path === '/userinfo') {
    const tok = bearer(req) || q.get('token');
    const t = tok && accessTokens.get(tok);
    if (!t) return json(res, 401, { error: 'invalid_token' });
    const user = USERS[t.username];
    const body = {
      sub: user.username, email: user.email, role: user.role,
      scope: t.scope, profile: user.profile,
    };
    // Sekret (flaga Zadania 4) widoczny tylko dla konta admina.
    if (user.secret) body.secret = user.secret;
    return json(res, 200, body);
  }

  // --- Resource server: /admin (wymaga scope "admin") ---
  if (req.method === 'GET' && path === '/admin') {
    const tok = bearer(req) || q.get('token');
    const t = tok && accessTokens.get(tok);
    if (!t) return send(res, 401, layout('/admin', `${navBar()}<h1>401 — brak tokenu</h1>`));
    // PODATNOSC (Zadanie 2): autoryzacja wylacznie na podstawie scope w tokenie,
    // bez sprawdzania rzeczywistej roli uzytkownika.
    const scopes = String(t.scope).split(/\s+/);
    if (!scopes.includes('admin')) {
      return send(res, 403, layout('/admin', `${navBar()}
        <h1>403 — token bez zakresu "admin"</h1>
        <p class="muted">Twój scope: <code>${escapeHtml(t.scope)}</code></p>`));
    }
    const rows = Object.values(USERS).map((x) =>
      `<tr><td>${x.username}</td><td>${x.email}</td><td>${x.role}</td></tr>`).join('');
    return send(res, 200, layout('/admin', `${navBar()}
      <h1>🔐 Panel administratora</h1>
      <div class="card">
        <p class="flag">${FLAGS.task2}</p>
        <table border="1" cellpadding="8" style="border-collapse:collapse;margin-top:10px">
          <tr><th>użytkownik</th><th>email</th><th>rola</th></tr>${rows}
        </table>
      </div>`));
  }

  return send(res, 404, layout('404', `${navBar()}<h1>404</h1>`));
});

function bearer(req) {
  const h = req.headers['authorization'] || '';
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m ? m[1].trim() : null;
}
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

server.listen(PORT, () => {
  console.log(`\n  Podatna aplikacja OAuth2 dziala na ${BASE}/`);
  console.log(`  Konto testowe: user1 / password123\n`);
});
