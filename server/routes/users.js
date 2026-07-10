const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { db } = require('../db');

const router = express.Router();
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-in-production';

// Register
router.post('/register', async (req, res) => {
  try {
    const { username, password, publicKey } = req.body;

    if (!username || !password || !publicKey) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
    if (existing) {
      return res.status(409).json({ error: 'Username taken' });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    
    const result = db.prepare(`
      INSERT INTO users (username, password_hash, public_key) 
      VALUES (?, ?, ?)
    `).run(username, passwordHash, publicKey);

    const token = jwt.sign({ userId: result.lastInsertRowid, username }, JWT_SECRET, { expiresIn: '30d' });

    res.json({ 
      success: true, 
      token, 
      userId: result.lastInsertRowid,
      username 
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
router.post('/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ userId: user.id, username }, JWT_SECRET, { expiresIn: '30d' });

    res.json({ 
      success: true, 
      token, 
      userId: user.id,
      username,
      publicKey: user.public_key
    });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Get all users (for contact list)
router.get('/list', authenticateToken, (req, res) => {
  const users = db.prepare(`
    SELECT id, username, public_key, created_at 
    FROM users WHERE id != ?
  `).all(req.user.userId);

  res.json({ users });
});

// Get public key for a user
router.get('/:userId/publickey', authenticateToken, (req, res) => {
  const user = db.prepare('SELECT public_key, username FROM users WHERE id = ?').get(req.params.userId);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json(user);
});

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'No token' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
}

module.exports = router;
