const express = require('express');
const session = require('express-session');
const path = require('path');
const fs = require('fs');
const db = require('./database');

const app = express();
const PORT = 3000;

app.use(express.urlencoded({ extended: true }));

// A2: Hardcoded weak session secret
app.use(session({
  secret: 'secret123',
  resave: false,
  saveUninitialized: true,
  cookie: { httpOnly: false, secure: false }
}));

let sessionCounter = 0;

function renderPage(filePath, replacements = {}) {
  let html = fs.readFileSync(filePath, 'utf-8');
  for (const [key, value] of Object.entries(replacements)) {
    html = html.split(`{{${key}}}`).join(value);
  }
  return html;
}

function navBar(sessionUser) {
  const profileLink = sessionUser
    ? `<a href="/profile?id=${sessionUser.id}&session=${sessionUser.token}">Profile</a>`
    : `<a href="/login">Profile</a>`;
  const authLink = sessionUser
    ? `<a href="/logout">Logout (${sessionUser.username})</a>`
    : `<a href="/login">Login</a>`;
  return `
    <nav>
      ${authLink}
      <a href="/register">Register</a>
      <a href="/search">Search</a>
      ${profileLink}
      <a href="/admin">Admin</a>
    </nav>`;
}

// ---------- REGISTER ----------

app.get('/register', (req, res) => {
  const html = renderPage(path.join(__dirname, 'views', 'register.html'), {
    NAV: navBar(req.session.user),
    MESSAGE: ''
  });
  res.send(html);
});

app.post('/register', (req, res) => {
  const { username, password, email } = req.body;

  // A2: Password stored in plaintext
  try {
    db.prepare('INSERT INTO users (username, password, email) VALUES (?, ?, ?)').run(username, password, email);
  } catch (e) {
    const html = renderPage(path.join(__dirname, 'views', 'register.html'), {
      NAV: navBar(req.session.user),
      MESSAGE: '<p class="error">Username already taken.</p>'
    });
    return res.send(html);
  }

  res.redirect('/login');
});

// ---------- LOGIN ----------

app.get('/login', (req, res) => {
  const html = renderPage(path.join(__dirname, 'views', 'login.html'), {
    NAV: navBar(req.session.user),
    MESSAGE: ''
  });
  res.send(html);
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // A1: SQL Injection — raw string concatenation, no prepared statement
  const query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'";
  let user;
  try {
    user = db.prepare(query).get();
  } catch (e) {
    const html = renderPage(path.join(__dirname, 'views', 'login.html'), {
      NAV: navBar(null),
      MESSAGE: '<p class="error">SQL error: ' + e.message + '</p>'
    });
    return res.send(html);
  }

  if (user) {
    // A2: Weak, predictable session token (just the username)
    sessionCounter++;
    const token = user.username + '-' + sessionCounter;
    req.session.user = { id: user.id, username: user.username, token: token };

    // A2: Session ID exposed in URL
    return res.redirect('/profile?id=' + user.id + '&session=' + token);
  }

  // A2: No account lockout after failed attempts
  const html = renderPage(path.join(__dirname, 'views', 'login.html'), {
    NAV: navBar(null),
    MESSAGE: '<p class="error">Invalid username or password.</p>'
  });
  res.send(html);
});

// ---------- LOGOUT ----------

app.get('/logout', (req, res) => {
  req.session.destroy();
  res.redirect('/login');
});

// ---------- PROFILE ----------

app.get('/profile', (req, res) => {
  if (!req.session.user) return res.redirect('/login');

  // A5: IDOR — uses id from query param with no authorization check
  const id = req.query.id;
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);

  if (!user) {
    return res.send('User not found.');
  }

  // A7: Stored XSS — display_name and bio rendered without escaping
  const html = renderPage(path.join(__dirname, 'views', 'profile.html'), {
    NAV: navBar(req.session.user),
    USERNAME: user.username,
    EMAIL: user.email,
    DISPLAY_NAME: user.display_name || '',
    BIO: user.bio || '',
    USER_ID: String(user.id),
    SESSION: req.session.user.token
  });
  res.send(html);
});

// ---------- EDIT PROFILE ----------

app.get('/edit', (req, res) => {
  if (!req.session.user) return res.redirect('/login');

  // A5: IDOR — accepts any id, no ownership check
  const id = req.query.id;
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);

  if (!user) return res.send('User not found.');

  const html = renderPage(path.join(__dirname, 'views', 'edit.html'), {
    NAV: navBar(req.session.user),
    USER_ID: String(user.id),
    USERNAME: user.username,
    EMAIL: user.email,
    DISPLAY_NAME: user.display_name || '',
    BIO: user.bio || '',
    SESSION: req.session.user.token,
    MESSAGE: ''
  });
  res.send(html);
});

app.post('/edit', (req, res) => {
  if (!req.session.user) return res.redirect('/login');

  // A5: IDOR — no ownership verification
  const { id, email, display_name, bio } = req.body;
  db.prepare('UPDATE users SET email = ?, display_name = ?, bio = ? WHERE id = ?').run(email, display_name, bio, id);

  res.redirect('/profile?id=' + id + '&session=' + req.session.user.token);
});

// ---------- SEARCH ----------

app.get('/search', (req, res) => {
  const q = req.query.q || '';
  let results = [];
  let errorMsg = '';

  if (q) {
    // A1: SQL Injection — raw string concatenation
    const query = "SELECT id, username, email, display_name FROM users WHERE username LIKE '%" + q + "%'";
    try {
      results = db.prepare(query).all();
    } catch (e) {
      errorMsg = '<p class="error">SQL error: ' + e.message + '</p>';
    }
  }

  let resultsHtml = '';
  if (errorMsg) {
    resultsHtml = errorMsg;
  } else if (q && results.length === 0) {
    resultsHtml = '<p>No users found.</p>';
  } else {
    resultsHtml = results.map(u =>
      `<tr>
        <td>${u.id}</td>
        <td><a href="/profile?id=${u.id}">${u.username}</a></td>
        <td>${u.email}</td>
        <td>${u.display_name || ''}</td>
      </tr>`
    ).join('');
    if (resultsHtml) {
      resultsHtml = `
        <table>
          <tr><th>ID</th><th>Username</th><th>Email</th><th>Display Name</th></tr>
          ${resultsHtml}
        </table>`;
    }
  }

  // A7: Reflected XSS — search query rendered directly into HTML without sanitization
  const html = renderPage(path.join(__dirname, 'views', 'search.html'), {
    NAV: navBar(req.session.user),
    SEARCH_QUERY: q,
    RESULTS: resultsHtml
  });
  res.send(html);
});

// ---------- ADMIN ----------

// A5: No authentication check on admin page
app.get('/admin', (req, res) => {
  const users = db.prepare('SELECT * FROM users').all();

  // A2: Plaintext passwords displayed
  const rows = users.map(u =>
    `<tr>
      <td>${u.id}</td>
      <td>${u.username}</td>
      <td>${u.password}</td>
      <td>${u.email}</td>
      <td>${u.display_name || ''}</td>
    </tr>`
  ).join('');

  const html = renderPage(path.join(__dirname, 'views', 'admin.html'), {
    NAV: navBar(req.session.user),
    USER_ROWS: rows
  });
  res.send(html);
});

// ---------- ROOT ----------

app.get('/', (req, res) => {
  res.redirect('/login');
});

app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
