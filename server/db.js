const initSqlJs = require('sql.js');
const fs = require('fs');
const path = require('path');

let db = null;
const DB_PATH = path.join(__dirname, 'securechat.db');

async function initDB() {
  const SQL = await initSqlJs();
  
  // Load existing DB or create new one
  if (fs.existsSync(DB_PATH)) {
    const fileBuffer = fs.readFileSync(DB_PATH);
    db = new SQL.Database(fileBuffer);
    console.log('✅ Database loaded from file');
  } else {
    db = new SQL.Database();
    console.log('✅ New database created');
  }

  // Create tables
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      public_key TEXT NOT NULL,
      created_at INTEGER DEFAULT (strftime('%s', 'now'))
    )
  `);

  db.run(`
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sender_id INTEGER NOT NULL,
      recipient_id INTEGER NOT NULL,
      ciphertext TEXT NOT NULL,
      iv TEXT NOT NULL,
      timestamp INTEGER DEFAULT (strftime('%s', 'now')),
      delivered INTEGER DEFAULT 0
    )
  `);

  db.run(`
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

  saveDB();
  console.log('✅ Database initialized');
}

// Save DB to disk after changes
function saveDB() {
  if (db) {
    const data = db.export();
    fs.writeFileSync(DB_PATH, Buffer.from(data));
  }
}

// Helper: Run a query and get all results
function all(sql, params = []) {
  try {
    const stmt = db.prepare(sql);
    stmt.bind(params);
    const results = [];
    while (stmt.step()) {
      results.push(stmt.getAsObject());
    }
    stmt.free();
    return results;
  } catch (err) {
    console.error('Query error:', err);
    return [];
  }
}

// Helper: Run a query and get first result
function get(sql, params = []) {
  const results = all(sql, params);
  return results[0] || null;
}

// Helper: Run INSERT/UPDATE/DELETE
function run(sql, params = []) {
  try {
    const stmt = db.prepare(sql);
    stmt.bind(params);
    stmt.step();
    stmt.free();
    saveDB();
    
    // Get last insert ID
    const idResult = db.exec("SELECT last_insert_rowid() as id");
    return { 
      success: true, 
      lastInsertRowid: idResult[0]?.values[0]?.[0] || 0 
    };
  } catch (err) {
    console.error('Run error:', err);
    return { success: false, error: err.message };
  }
}

module.exports = { initDB, all, get, run, saveDB };
