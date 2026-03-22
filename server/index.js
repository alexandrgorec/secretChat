'use strict';

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { WebSocketServer } = require('ws');
const Database = require('better-sqlite3');

const PORT = process.env.PORT || 3000;
const HTTPS_PORT = process.env.HTTPS_PORT || 3443;
const MAX_MESSAGE_SIZE = 50 * 1024 * 1024; // 50 MB
const CLIENT_DIR = path.join(__dirname, '..', 'client');
const DB_PATH = path.join(__dirname, 'chat.db');

// ── Database ─────────────────────────────────────────────────────────
// Stores: user auth hashes, P2P pairs, encrypted message payloads.
// Server NEVER sees plaintext messages or encryption keys.

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    username     TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    created_at   INTEGER NOT NULL
  )
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS pairs (
    pair_id   TEXT PRIMARY KEY,
    user1     TEXT NOT NULL,
    user2     TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(user1, user2)
  )
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS messages (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    pair_id   TEXT    NOT NULL,
    from_user TEXT    NOT NULL,
    payload   TEXT    NOT NULL,
    timestamp INTEGER NOT NULL
  )
`);
db.exec(`CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(pair_id, id)`);

// Prepared statements
const stmt = {
  registerUser: db.prepare(
    'INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)'
  ),
  getUser: db.prepare('SELECT * FROM users WHERE username = ?'),
  createPair: db.prepare(
    'INSERT OR IGNORE INTO pairs (pair_id, user1, user2, created_at) VALUES (?, ?, ?, ?)'
  ),
  getPair: db.prepare('SELECT * FROM pairs WHERE pair_id = ?'),
  getUserPairs: db.prepare(
    'SELECT * FROM pairs WHERE user1 = ? OR user2 = ?'
  ),
  insertMessage: db.prepare(
    'INSERT INTO messages (pair_id, from_user, payload, timestamp) VALUES (?, ?, ?, ?)'
  ),
  getHistory: db.prepare(
    'SELECT from_user, payload, timestamp FROM messages WHERE pair_id = ? ORDER BY id ASC'
  ),
};

// ── Auth helpers ─────────────────────────────────────────────────────

function hashPasswordAsync(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString('hex');
    crypto.scrypt(password, salt, 64, (err, derived) => {
      if (err) return reject(err);
      resolve(`${salt}:${derived.toString('hex')}`);
    });
  });
}

function verifyPasswordAsync(password, stored) {
  return new Promise((resolve, reject) => {
    const parts = stored.split(':');
    if (parts.length !== 2 || !parts[0] || !parts[1]) {
      return resolve(false);
    }
    const [salt, hash] = parts;
    crypto.scrypt(password, salt, 64, (err, derived) => {
      if (err) return reject(err);
      try {
        resolve(crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(derived.toString('hex'), 'hex')));
      } catch {
        resolve(false);
      }
    });
  });
}

function makePairId(user1, user2) {
  return [user1, user2].sort().join(':');
}

// ── HTTP server ──────────────────────────────────────────────────────

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
};

const httpServer = http.createServer((req, res) => {
  let urlPath = req.url.split('?')[0];
  if (urlPath === '/') urlPath = '/index.html';

  const filePath = path.join(CLIENT_DIR, path.normalize(urlPath));
  if (!filePath.startsWith(CLIENT_DIR + path.sep) && filePath !== CLIENT_DIR) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404);
      res.end('Not found');
      return;
    }
    const ext = path.extname(filePath);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; media-src 'self' data: blob:; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'",
    });
    res.end(data);
  });
});

// ── State ────────────────────────────────────────────────────────────
// online: Map<username, ws>
const online = new Map();

// ── HTTPS server (for LAN access — crypto.subtle requires secure context) ──
let httpsServer = null;
const certPath = path.join(__dirname, 'cert.pem');
const keyPath = path.join(__dirname, 'key.pem');

if (fs.existsSync(certPath) && fs.existsSync(keyPath)) {
  httpsServer = https.createServer(
    { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) },
    httpServer.listeners('request')[0]
  );
}

// ── WebSocket server ─────────────────────────────────────────────────
const wss = new WebSocketServer({ server: httpServer, maxPayload: MAX_MESSAGE_SIZE });

httpServer.listen(PORT, () => {
  console.log(`HTTP  → http://localhost:${PORT}`);
});

if (httpsServer) {
  const wssSecure = new WebSocketServer({ server: httpsServer, maxPayload: MAX_MESSAGE_SIZE });
  wssSecure.on('connection', (ws) => wss.emit('connection', ws));

  httpsServer.listen(HTTPS_PORT, () => {
    console.log(`HTTPS → https://localhost:${HTTPS_PORT}`);
  });
}

wss.on('connection', (ws) => {
  ws.isAlive = true;
  ws.username = null;       // set after login
  ws.activePairId = null;   // set when user opens a chat

  ws.on('pong', () => { ws.isAlive = true; });

  ws.on('message', async (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      ws.send(JSON.stringify({ type: 'error', message: 'Invalid JSON' }));
      return;
    }
    try {
      await handleMessage(ws, msg);
    } catch (err) {
      ws.send(JSON.stringify({ type: 'error', message: 'Internal server error' }));
    }
  });

  ws.on('close', () => handleDisconnect(ws));
  ws.on('error', (err) => {
    // error is always followed by close, so just log here
  });
});

// ── Heartbeat ────────────────────────────────────────────────────────
const heartbeat = setInterval(() => {
  for (const client of wss.clients) {
    if (!client.isAlive) { client.terminate(); continue; }
    client.isAlive = false;
    client.ping();
  }
}, 30_000);

wss.on('close', () => clearInterval(heartbeat));

// ── Message routing ──────────────────────────────────────────────────

async function handleMessage(ws, msg) {
  switch (msg.type) {
    case 'register':  return handleRegister(ws, msg);
    case 'login':     return handleLogin(ws, msg);
    case 'get_pairs': return handleGetPairs(ws);
    case 'open_chat': return handleOpenChat(ws, msg);
    case 'encrypted': return handleEncrypted(ws, msg);
    case 'call_signal': return handleCallSignal(ws, msg);
    default:
      ws.send(JSON.stringify({ type: 'error', message: 'Unknown message type' }));
  }
}

// ── Register ─────────────────────────────────────────────────────────

async function handleRegister(ws, msg) {
  const { username, password } = msg;

  if (!username || typeof username !== 'string' || username.length < 2 || username.length > 30) {
    ws.send(JSON.stringify({ type: 'error', message: 'Username must be 2-30 characters' }));
    return;
  }
  if (!password || typeof password !== 'string' || password.length < 8) {
    ws.send(JSON.stringify({ type: 'error', message: 'Password must be at least 8 characters' }));
    return;
  }

  const hash = await hashPasswordAsync(password);

  try {
    stmt.registerUser.run(username, hash, Date.now());
  } catch (err) {
    // UNIQUE constraint handles TOCTOU — no separate pre-check needed
    if (err.message && err.message.includes('UNIQUE')) {
      ws.send(JSON.stringify({ type: 'error', message: 'Username already taken' }));
    } else {
      ws.send(JSON.stringify({ type: 'error', message: 'Registration failed' }));
    }
    return;
  }

  ws.send(JSON.stringify({ type: 'registered', username }));
}

// ── Login ────────────────────────────────────────────────────────────

async function handleLogin(ws, msg) {
  const { username, password } = msg;

  if (!username || !password) {
    ws.send(JSON.stringify({ type: 'error', message: 'Username and password required' }));
    return;
  }

  const user = stmt.getUser.get(username);
  if (!user || !(await verifyPasswordAsync(password, user.password_hash))) {
    ws.send(JSON.stringify({ type: 'error', message: 'Invalid credentials' }));
    return;
  }

  // Kick previous session if exists
  const prev = online.get(username);
  if (prev && prev !== ws) {
    prev.send(JSON.stringify({ type: 'kicked', message: 'Logged in from another device' }));
    prev.close(1000);
  }

  ws.username = username;
  online.set(username, ws);

  ws.send(JSON.stringify({ type: 'logged_in', username }));
}

// ── Get pairs (contacts) ────────────────────────────────────────────

function handleGetPairs(ws) {
  if (!ws.username) {
    ws.send(JSON.stringify({ type: 'error', message: 'Not logged in' }));
    return;
  }

  const rows = stmt.getUserPairs.all(ws.username, ws.username);
  const pairs = rows.map((r) => ({
    pairId: r.pair_id,
    peer: r.user1 === ws.username ? r.user2 : r.user1,
  }));

  ws.send(JSON.stringify({ type: 'pairs', pairs }));
}

// ── Open chat (join or create P2P pair) ──────────────────────────────

function handleOpenChat(ws, msg) {
  if (!ws.username) {
    ws.send(JSON.stringify({ type: 'error', message: 'Not logged in' }));
    return;
  }

  const { peerName } = msg;

  if (!peerName || typeof peerName !== 'string' || peerName.length > 30) {
    ws.send(JSON.stringify({ type: 'error', message: 'Invalid peer name' }));
    return;
  }
  if (peerName === ws.username) {
    ws.send(JSON.stringify({ type: 'error', message: 'Cannot chat with yourself' }));
    return;
  }

  // Peer must be a registered user
  if (!stmt.getUser.get(peerName)) {
    ws.send(JSON.stringify({ type: 'error', message: 'User not found' }));
    return;
  }

  const pairId = makePairId(ws.username, peerName);

  // Create pair if doesn't exist
  const [u1, u2] = [ws.username, peerName].sort();
  stmt.createPair.run(pairId, u1, u2, Date.now());

  ws.activePairId = pairId;

  // Load message history
  const history = [];
  for (const row of stmt.getHistory.all(pairId)) {
    try {
      history.push({
        type: 'encrypted',
        from: row.from_user,
        payload: JSON.parse(row.payload),
        timestamp: row.timestamp,
      });
    } catch {
      // Skip corrupted rows
    }
  }

  // Check if peer is online
  const peerWs = online.get(peerName);
  const peerOnline = peerWs && peerWs.readyState === 1;

  ws.send(JSON.stringify({
    type: 'chat_opened',
    pairId,
    peer: peerName,
    peerOnline,
    history,
  }));

  // Notify peer that this user opened the chat
  if (peerOnline) {
    peerWs.send(JSON.stringify({
      type: 'peer_online',
      username: ws.username,
    }));
  }
}

// ── Relay encrypted message ──────────────────────────────────────────

function handleEncrypted(ws, msg) {
  if (!ws.username) {
    ws.send(JSON.stringify({ type: 'error', message: 'Not logged in' }));
    return;
  }
  if (!ws.activePairId) {
    ws.send(JSON.stringify({ type: 'error', message: 'No active chat' }));
    return;
  }
  if (!msg.payload || typeof msg.payload !== 'object') {
    ws.send(JSON.stringify({ type: 'error', message: 'Missing payload' }));
    return;
  }
  // Validate payload is a reasonable opaque blob (iv + ciphertext)
  const payloadStr = JSON.stringify(msg.payload);
  if (payloadStr.length > MAX_MESSAGE_SIZE) {
    ws.send(JSON.stringify({ type: 'error', message: 'Payload too large' }));
    return;
  }

  const timestamp = Date.now();

  try {
    stmt.insertMessage.run(ws.activePairId, ws.username, JSON.stringify(msg.payload), timestamp);
  } catch {
    ws.send(JSON.stringify({ type: 'error', message: 'Failed to persist message' }));
    return;
  }

  // Find peer and relay
  const pair = stmt.getPair.get(ws.activePairId);
  if (!pair) return;

  const peerName = pair.user1 === ws.username ? pair.user2 : pair.user1;
  const peerWs = online.get(peerName);

  if (peerWs && peerWs.readyState === 1 && peerWs.activePairId === ws.activePairId) {
    peerWs.send(JSON.stringify({
      type: 'encrypted',
      from: ws.username,
      payload: msg.payload,
      timestamp,
    }));
  }
}

// ── WebRTC signaling relay ───────────────────────────────────────────
// Relays encrypted signaling data (SDP offer/answer, ICE candidates)
// between peers. Server never sees plaintext signaling — it's all
// encrypted with the same AES-256-GCM key as chat messages.

function handleCallSignal(ws, msg) {
  if (!ws.username) {
    ws.send(JSON.stringify({ type: 'error', message: 'Not logged in' }));
    return;
  }
  if (!ws.activePairId) {
    ws.send(JSON.stringify({ type: 'error', message: 'No active chat' }));
    return;
  }

  const { signal, payload } = msg;
  if (!signal || !['offer', 'answer', 'ice', 'call_end', 'call_reject'].includes(signal)) {
    ws.send(JSON.stringify({ type: 'error', message: 'Invalid signal type' }));
    return;
  }

  // Find peer
  const pair = stmt.getPair.get(ws.activePairId);
  if (!pair) return;

  const peerName = pair.user1 === ws.username ? pair.user2 : pair.user1;
  const peerWs = online.get(peerName);

  // [HIGH fix] Only relay if peer is in the same chat (consistent with handleEncrypted)
  if (peerWs && peerWs.readyState === 1 && peerWs.activePairId === ws.activePairId) {
    peerWs.send(JSON.stringify({
      type: 'call_signal',
      signal,
      from: ws.username,
      payload: payload || null,
    }));
  } else if (signal === 'offer') {
    // Peer is offline — notify caller
    ws.send(JSON.stringify({
      type: 'call_signal',
      signal: 'call_end',
      from: 'system',
      payload: null,
    }));
  }
}

// ── Disconnect ───────────────────────────────────────────────────────

function handleDisconnect(ws) {
  if (ws.username) {
    // Only remove from online if this is the current session
    if (online.get(ws.username) === ws) {
      online.delete(ws.username);
    }
    // Notify peers in active chats
    notifyPeersOffline(ws.username);
  }
  ws.username = null;
  ws.activePairId = null;
}

function notifyPeersOffline(username) {
  const rows = stmt.getUserPairs.all(username, username);
  for (const r of rows) {
    const peerName = r.user1 === username ? r.user2 : r.user1;
    const peerWs = online.get(peerName);
    if (peerWs && peerWs.readyState === 1) {
      peerWs.send(JSON.stringify({
        type: 'peer_offline',
        username,
      }));
    }
  }
}

// ── Graceful shutdown ────────────────────────────────────────────────

function shutdown() {
  console.log('\nShutting down...');
  clearInterval(heartbeat);
  for (const client of wss.clients) {
    client.close(1001, 'Server shutting down');
  }
  wss.close(() => {
    httpServer.close(() => {
      if (httpsServer) {
        httpsServer.close(() => { db.close(); console.log('Server closed'); process.exit(0); });
      } else {
        db.close(); console.log('Server closed'); process.exit(0);
      }
    });
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
