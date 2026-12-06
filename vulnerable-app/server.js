const express = require('express');
const fs = require('fs');
const path = require('path');
const pool = require('./db');

const app = express();
const PORT = 3000;
const LOG_FILE = path.join(__dirname, 'access.log');

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

function logEvent(req, statusCode, durationMs, note) {
  const entry = JSON.stringify({
    timestamp: new Date().toISOString(),
    ip: req.ip,
    method: req.method,
    path: req.originalUrl,
    status: statusCode,
    duration_ms: durationMs,
    note
  }) + '\n';
  fs.appendFileSync(LOG_FILE, entry, 'utf8');
}

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'views', 'login.html'));
});

// Intentionally vulnerable login: direct string interpolation + distinct error messages
app.post('/login', async (req, res) => {
  const start = Date.now();
  const { username = '', password = '' } = req.body;

  // Deliberately vulnerable SQL query for controlled lab testing
  const query = `SELECT id, username, role, password_hash FROM users WHERE username = '${username}'`;

  try {
    const [rows] = await pool.query(query);
    const duration = Date.now() - start;

    if (rows.length === 0) {
      logEvent(req, 401, duration, `login_user_not_found:${username}`);
      return res.status(401).json({ ok: false, message: 'User does not exist.' });
    }

    // Lab simulation: in vulnerable-app we don't yet verify bcrypt hashes properly
    if (password !== 'LabPass123!') {
      logEvent(req, 401, duration, `login_bad_password:${username}`);
      return res.status(401).json({ ok: false, message: 'Invalid password for existing user.' });
    }

    logEvent(req, 200, duration, `login_success:${rows[0].username}`);
    return res.json({
      ok: true,
      message: 'Authenticated (lab)',
      user: { id: rows[0].id, username: rows[0].username, role: rows[0].role }
    });
  } catch (err) {
    const duration = Date.now() - start;
    logEvent(req, 500, duration, `sql_error:${err.message}`);
    return res.status(500).json({ ok: false, message: 'Query error', detail: err.message });
  }
});

// Intentionally vulnerable boolean/time-based blind SQLi endpoint
app.get('/user-check', async (req, res) => {
  const start = Date.now();
  const username = req.query.username || '';

  // Deliberately vulnerable query allowing boolean conditions or SLEEP() in lab testing
  const query = `SELECT id FROM users WHERE username = '${username}' LIMIT 1`;

  try {
    const [rows] = await pool.query(query);
    const duration = Date.now() - start;
    const exists = rows.length > 0;

    logEvent(req, 200, duration, `user_check:exists=${exists}:input=${username}`);
    return res.json({
      exists,
      message: exists ? 'Account record matched.' : 'No matching account record.'
    });
  } catch (err) {
    const duration = Date.now() - start;
    logEvent(req, 500, duration, `sql_error:${err.message}`);
    return res.status(500).json({ ok: false, message: 'Query error', detail: err.message });
  }
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(`Vulnerable lab running at http://127.0.0.1:${PORT}`);
});