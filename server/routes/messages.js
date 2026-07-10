const express = require('express');
const jwt = require('jsonwebtoken');
const { all, get, run } = require('../db');

const router = express.Router();
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-in-production-please';

// Send encrypted message
router.post('/send', authenticateToken, (req, res) => {
  try {
    const { recipientId, ciphertext, iv } = req.body;

    if (!recipientId || !ciphertext || !iv) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    // Verify recipient exists
    const recipient = get('SELECT id FROM users WHERE id = ?', [recipientId]);
    if (!recipient) {
      return res.status(404).json({ error: 'Recipient not found' });
    }

    const result = run(
      'INSERT INTO messages (sender_id, recipient_id, ciphertext, iv) VALUES (?, ?, ?, ?)',
      [req.user.userId, recipientId, ciphertext, iv]
    );

    if (!result.success) {
      return res.status(500).json({ error: 'Failed to send message' });
    }

    res.json({ success: true, messageId: result.lastInsertRowid });
  } catch (error) {
    console.error('Send error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// Get all messages for current user (inbox)
router.get('/inbox', authenticateToken, (req, res) => {
  const messages = all(
    `SELECT m.*, u.username as sender_name 
     FROM messages m
     JOIN users u ON m.sender_id = u.id
     WHERE m.recipient_id = ?
     ORDER BY m.timestamp ASC`,
    [req.user.userId]
  );
  res.json({ messages });
});

// Get conversation between two users
router.get('/conversation/:otherUserId', authenticateToken, (req, res) => {
  const otherId = parseInt(req.params.otherUserId);
  const myId = req.user.userId;

  const messages = all(
    `SELECT * FROM messages 
     WHERE (sender_id = ? AND recipient_id = ?) 
        OR (sender_id = ? AND recipient_id = ?)
     ORDER BY timestamp ASC`,
    [myId, otherId, otherId, myId]
  );

  res.json({ messages });
});

function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'No token provided' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
}

module.exports = router;
