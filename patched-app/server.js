const express = require('express');
const bcrypt = require('bcrypt');
const fs = require('fs');
const path = require('path');
const pool = require('./db');

const app = express();
const PORT = 3001;
const LOG_FILE = path.join(__dirname, 'access.log');

const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_MINUTES = 5;
const GENERIC_AUTH_ERROR = 'Invalid username or password.';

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

app.post('/login', async (req, res) => {
  const start = Date.now();
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');

  try {
    const [rows] = await pool.execute(
      'SELECT id, username, role, password_hash, failed_attempts, locked_until FROM users WHERE username = ? LIMIT 1',
      [username]
    );

    if (rows.length === 0) {
      const duration = Date.now() - start;
      logEvent(req, 401, duration, 'login_failed_generic');
      return res.status(401).json({ ok: false, message: GENERIC_AUTH_ERROR });
    }

    const user = rows[0];

    if (user.locked_until && new Date(user.locked_until) > new Date()) {
      const duration = Date.now() - start;
      logEvent(req, 429, duration, `login_locked:${user.username}`);
      return res.status(429).json({
        ok: false,
        message: 'Account temporarily locked due to repeated failed attempts. Try again later.'
      });
    }

    const passwordMatch = await bcrypt.compare(password, user.password_hash);

    if (!passwordMatch) {
      const nextAttempts = user.failed_attempts + 1;
      const shouldLock = nextAttempts >= MAX_FAILED_ATTEMPTS;
      const lockUntil = shouldLock
        ? new Date(Date.now() + LOCKOUT_MINUTES * 60 * 1000)
        : null;

      await pool.execute(
        'UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?',
        [shouldLock ? 0 : nextAttempts, lockUntil, user.id]
      );

      const duration = Date.now() - start;
      logEvent(
        req,
        401,
        duration,
        shouldLock ? `account_locked:${user.username}` : `login_failed:${user.username}`
      );
      return res.status(401).json({ ok: false, message: GENERIC_AUTH_ERROR });
    }

    await pool.execute(
      'UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?',
      [user.id]
    );

    const duration = Date.now() - start;
    logEvent(req, 200, duration, `login_success:${user.username}`);
    return res.json({
      ok: true,
      message: 'Authenticated securely',
      user: { id: user.id, username: user.username, role: user.role }
    });
  } catch (err) {
    const duration = Date.now() - start;
    logEvent(req, 500, duration, 'internal_error');
    return res.status(500).json({ ok: false, message: 'Internal server error.' });
  }
});

app.get('/user-check', async (req, res) => {
  const start = Date.now();
  const username = String(req.query.username || '').trim();

  try {
    const [rows] = await pool.execute(
      'SELECT id FROM users WHERE username = ? LIMIT 1',
      [username]
    );

    const duration = Date.now() - start;
    const exists = rows.length > 0;

    logEvent(req, 200, duration, `user_check:exists=${exists}`);
    return res.json({
      exists,
      message: exists ? 'Account record matched.' : 'No matching account record.'
    });
  } catch (err) {
    const duration = Date.now() - start;
    logEvent(req, 500, duration, 'internal_error');
    return res.status(500).json({ ok: false, message: 'Internal server error.' });
  }
});

app.listen(PORT, '127.0.0.1', () => {
  console.log(`Patched lab running at http://127.0.0.1:${PORT}`);
});