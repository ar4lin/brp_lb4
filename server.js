const express = require('express');
const jwt = require('jsonwebtoken');
const morgan = require('morgan');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'replace-this-with-a-strong-secret';

const USERS = {
  student: 'password123',
};

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(morgan('dev'));
app.use('/public', express.static(path.join(__dirname, 'public')));

function logFailedAttempt(req, reason) {
  const entry = {
    time: new Date().toISOString(),
    ip: req.ip || req.connection.remoteAddress,
    path: req.originalUrl,
    reason,
  };
  const line = JSON.stringify(entry) + '\n';
  fs.appendFile(path.join(__dirname, 'failed.log'), line, (err) => {
    if (err) console.error('Не вдалося записати лог:', err);
  });
}

app.get('/', (req, res) => {
  res.redirect('/public/index.html');
});

app.post('/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: 'Missing username or password' });
  }

  const expected = USERS[username];
  if (!expected || expected !== password) {
    logFailedAttempt(req, 'Invalid credentials');
    return res.status(401).json({ error: 'Invalid username or password' });
  }

  const payload = { sub: username };
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '2m' });

  res.json({
    token,
    expiresInSeconds: 120
  });
});

function authenticateToken(req, res, next) {
  const auth = req.headers['authorization'];
  if (!auth) {
    logFailedAttempt(req, 'Missing Authorization header');
    return res.status(401).json({ error: 'Missing Authorization header' });
  }

  const parts = auth.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    logFailedAttempt(req, 'Malformed Authorization header');
    return res.status(400).json({ error: 'Malformed Authorization header' });
  }

  const token = parts[1];
  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) {
      logFailedAttempt(req, `Token verification failed: ${err.message}`);
      return res.status(401).json({ error: 'Invalid or expired token' });
    }
    req.user = decoded;
    next();
  });
}

app.get('/protected', authenticateToken, (req, res) => {
  res.json({
    message: 'Access granted',
    user: req.user.sub,
    tokenPayload: req.user
  });
});

app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
  console.log(`Open http://localhost:${PORT}/public/index.html to test the form`);
});