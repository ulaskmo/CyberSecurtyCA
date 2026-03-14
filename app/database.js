const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'app.db'));

db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE,
    password TEXT,
    email TEXT,
    display_name TEXT DEFAULT '',
    bio TEXT DEFAULT ''
  )
`);

const existing = db.prepare('SELECT COUNT(*) AS count FROM users').get();
if (existing.count === 0) {
  const insert = db.prepare(
    'INSERT INTO users (username, password, email, display_name, bio) VALUES (?, ?, ?, ?, ?)'
  );
  insert.run('admin', 'admin123', 'admin@example.com', 'Administrator', 'Site admin account');
  insert.run('alice', 'password1', 'alice@example.com', 'Alice Smith', 'Just a regular user');
  insert.run('bob', 'qwerty', 'bob@example.com', 'Bob Jones', 'Another regular user');
}

module.exports = db;
