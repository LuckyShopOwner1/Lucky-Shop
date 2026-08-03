// Lucky Shop — real backend server.
// Zero external dependencies on purpose: works with just `node server.js`,
// no `npm install` step, no build step. Uses Node's built-in http, crypto and fs modules.
//
// Storage: a single JSON file (data.json) acting as the database.
// Good enough for a small/medium community marketplace. If Lucky Shop grows a lot,
// swap this for a real database (Postgres/SQLite) later — the API surface below
// would not need to change for the frontend.

const http = require('http');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(__dirname, 'data.json');
const PUBLIC_DIR = path.join(__dirname, 'public');
const SESSION_DAYS = 30;

// ---------- tiny JSON "database" ----------
function loadData() {
  try {
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch (e) {
    return { users: {}, listings: [], sessions: {} };
  }
}
function saveData(data) {
  // write to a temp file then rename — avoids a half-written file if the process
  // gets killed mid-write.
  const tmp = DATA_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}
let db = loadData();

// ---------- password hashing (scrypt, built into Node, salted) ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash };
}
function verifyPassword(password, salt, expectedHash) {
  const hash = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHash, 'hex');
  if (hash.length !== expected.length) return false;
  return crypto.timingSafeEqual(hash, expected);
}

// ---------- sessions ----------
function createSession(username) {
  const token = crypto.randomBytes(32).toString('hex');
  db.sessions[token] = { username, expires: Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000 };
  saveData(db);
  return token;
}
function getSessionUser(req) {
  const auth = req.headers['authorization'] || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  if (!token) return null;
  const session = db.sessions[token];
  if (!session) return null;
  if (session.expires < Date.now()) {
    delete db.sessions[token];
    saveData(db);
    return null;
  }
  return session.username;
}
function destroySession(req) {
  const auth = req.headers['authorization'] || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : null;
  if (token && db.sessions[token]) {
    delete db.sessions[token];
    saveData(db);
  }
}

// ---------- helpers ----------
function sendJSON(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 1e6) { reject(new Error('Payload too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); }
      catch (e) { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}
const USERNAME_RE = /^[a-zA-Zа-яА-Я0-9_]{3,20}$/;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};
function serveStatic(req, res, urlPath) {
  let filePath = urlPath === '/' ? '/index.html' : urlPath;
  filePath = path.normalize(filePath).replace(/^(\.\.[\/\\])+/, ''); // basic traversal guard
  const full = path.join(PUBLIC_DIR, filePath);
  if (!full.startsWith(PUBLIC_DIR)) { res.writeHead(403); res.end('Forbidden'); return; }
  fs.readFile(full, (err, content) => {
    if (err) { res.writeHead(404); res.end('Not found'); return; }
    const ext = path.extname(full);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(content);
  });
}

// ---------- API route handlers ----------
async function handleApi(req, res, urlPath) {
  try {
    if (urlPath === '/api/check-username' && req.method === 'GET') {
      const u = new URL(req.url, 'http://x').searchParams.get('u') || '';
      const valid = USERNAME_RE.test(u);
      const available = valid && !db.users[u];
      return sendJSON(res, 200, { valid, available });
    }

    if (urlPath === '/api/register' && req.method === 'POST') {
      const { username, password } = await readBody(req);
      if (!username || !USERNAME_RE.test(username)) {
        return sendJSON(res, 400, { error: 'Ник должен быть 3-20 символов: буквы, цифры, подчёркивание' });
      }
      if (!password || password.length < 6) {
        return sendJSON(res, 400, { error: 'Пароль должен быть от 6 символов' });
      }
      if (db.users[username]) {
        return sendJSON(res, 409, { error: 'Такой ник уже занят' });
      }
      const { salt, hash } = hashPassword(password);
      db.users[username] = { salt, hash, joined: Date.now() };
      saveData(db);
      const token = createSession(username);
      return sendJSON(res, 200, { success: true, token, username });
    }

    if (urlPath === '/api/login' && req.method === 'POST') {
      const { username, password } = await readBody(req);
      const user = db.users[username];
      if (!user || !verifyPassword(password || '', user.salt, user.hash)) {
        return sendJSON(res, 401, { error: 'Неверный ник или пароль' });
      }
      const token = createSession(username);
      return sendJSON(res, 200, { success: true, token, username });
    }

    if (urlPath === '/api/logout' && req.method === 'POST') {
      destroySession(req);
      return sendJSON(res, 200, { success: true });
    }

    if (urlPath === '/api/me' && req.method === 'GET') {
      const username = getSessionUser(req);
      if (!username) return sendJSON(res, 401, { error: 'Не авторизован' });
      return sendJSON(res, 200, { username });
    }

    if (urlPath === '/api/listings' && req.method === 'GET') {
      const sorted = [...db.listings].sort((a, b) => b.createdAt - a.createdAt);
      return sendJSON(res, 200, { listings: sorted });
    }

    if (urlPath === '/api/listings' && req.method === 'POST') {
      const username = getSessionUser(req);
      if (!username) return sendJSON(res, 401, { error: 'Нужно войти в аккаунт' });
      const { name, cat, tier, price, glyph, desc, terms } = await readBody(req);
      if (!name || String(name).trim().length < 2) return sendJSON(res, 400, { error: 'Укажи название предмета' });
      const priceNum = Number(price);
      if (!priceNum || priceNum <= 0) return sendJSON(res, 400, { error: 'Укажи цену больше нуля' });
      const listing = {
        id: 'lot_' + Date.now() + '_' + crypto.randomBytes(3).toString('hex'),
        name: String(name).trim().slice(0, 80),
        cat: String(cat || 'Нож').slice(0, 30),
        tier: ['godly', 'legendary', 'rare', 'vintage'].includes(tier) ? tier : 'rare',
        price: priceNum,
        glyph: String(glyph || '✨').slice(0, 4),
        desc: String(desc || '').slice(0, 500),
        terms: String(terms || '').slice(0, 300),
        seller: username,
        createdAt: Date.now(),
      };
      db.listings.push(listing);
      saveData(db);
      return sendJSON(res, 200, { success: true, listing });
    }

    const delMatch = urlPath.match(/^\/api\/listings\/([a-zA-Z0-9_]+)$/);
    if (delMatch && req.method === 'DELETE') {
      const username = getSessionUser(req);
      if (!username) return sendJSON(res, 401, { error: 'Нужно войти в аккаунт' });
      const id = delMatch[1];
      const listing = db.listings.find((l) => l.id === id);
      if (!listing) return sendJSON(res, 404, { error: 'Лот не найден' });
      if (listing.seller !== username) return sendJSON(res, 403, { error: 'Это не твой лот' });
      db.listings = db.listings.filter((l) => l.id !== id);
      saveData(db);
      return sendJSON(res, 200, { success: true });
    }

    return sendJSON(res, 404, { error: 'Неизвестный маршрут' });
  } catch (e) {
    return sendJSON(res, 400, { error: e.message || 'Ошибка запроса' });
  }
}

// ---------- HTTP server ----------
const server = http.createServer((req, res) => {
  const urlPath = req.url.split('?')[0];
  if (urlPath.startsWith('/api/')) {
    handleApi(req, res, urlPath);
  } else {
    serveStatic(req, res, urlPath);
  }
});

server.listen(PORT, () => {
  console.log(`Lucky Shop server running at http://localhost:${PORT}`);
  console.log(`Data file: ${DATA_FILE}`);
});
