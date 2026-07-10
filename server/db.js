const Database = require('better-sqlite3');
const path = require('path');

const db = new Database(path.join(__dirname, 'securechat.db'));

function initDB() {
  // Users table (no password storage - only bcrypt hash)
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      public_key TEXT NOT NULL,
      created_at INTEGER DEFAULT (strftime('%s', 'now'))
    )
  `);

  // Messages table (server CANNOT read these - encrypted!)
  db.exec(`
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id INTEGER NOT NULL,
      recipient_id INTEGER NOT NULL,
      ciphertext TEXT NOT NULL,
      iv TEXT NOT NULL,
      timestamp INTEGER DEFAULT (strftime('%s', 'now')),
      delivered INTEGER DEFAULT 0,
      FOREIGN KEY (sender_id) REFERENCES users(id),
      FOREIGN KEY (recipient_id) REFERENCES users(id)
    )
  `);

  // Files table (stores encrypted blobs)
  db.exec(`
    CREATE TABLE IF NOT EXISTS files (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id INTEGER NOT NULL,
      recipient_id INTEGER NOT NULL,
      filename TEXT NOT NULL,
      encrypted_data BLOB NOT NULL,
      iv TEXT NOT NULL,
      size INTEGER NOT NULL,
      timestamp INTEGER DEFAULT (strftime('%s', 'now'))
    )
  `);

  console.log('✅ Database initialized');
}

module.exports = { db, initDB };
