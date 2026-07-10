const express = require('express');
const jwt = require('jsonwebtoken');
const { db } = require('../db');

const router = express.Router();
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-in-production';

// Send encrypted message
router.post('/send', authenticateToken, (req, res) => {
  try {
    const { recipientId, ciphertext, iv } = req.body;

    if (!recipientId || !ciphertext || !iv) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    const result = db.prepare(`
      INSERT INTO messages (sender_id, recipient_id, ciphertext, iv) 
      VALUES (?, ?, ?, ?)
    `).run(req.user.userId, recipientId, ciphertext, iv);

    res.json({ success: true, messageId: result.lastInsertRowid });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Get messages for current user
router.get('/inbox', authenticateToken, (req, res) => {
  const messages = db.prepare(`
    SELECT m.*, u.username as sender_name
    FROM messages m
    JOIN users u ON m.sender_id = u.id
    WHERE m.recipient_id = ?
    ORDER BY m.timestamp ASC
  `).all(req.user.userId);

  res.json({ messages });
});

// Get messages between two users
router.get('/conversation/:otherUserId', authenticateToken, (req, res) => {
  const otherId = req.params.otherUserId;
  const myId = req.user.userId;

  const messages = db.prepare(`
    SELECT * FROM messages 
    WHERE (sender_id = ? AND recipient_id = ?) 
       OR (sender_id = ? AND recipient_id = ?)
    ORDER BY timestamp ASC
  `).all(myId, otherId, otherId, myId);

  res.json({ messages });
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
