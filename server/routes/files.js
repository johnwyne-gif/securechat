const express = require('express');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const { db } = require('../db');

const router = express.Router();
const upload = multer({ storage: multer.memoryStorage() });
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-in-production';

router.post('/upload', authenticateToken, upload.single('file'), (req, res) => {
  try {
    const { recipientId, iv } = req.body;
    const file = req.file;

    if (!file || !recipientId || !iv) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    const result = db.prepare(`
      INSERT INTO files (sender_id, recipient_id, filename, encrypted_data, iv, size) 
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(req.user.userId, recipientId, file.originalname, file.buffer, iv, file.size);

    res.json({ success: true, fileId: result.lastInsertRowid });
  } catch (error) {
    res.status(500).json({ error: 'Server error' });
  }
});

router.get('/download/:fileId', authenticateToken, (req, res) => {
  const file = db.prepare('SELECT * FROM files WHERE id = ?').get(req.params.fileId);
  
  if (!file) return res.status(404).json({ error: 'File not found' });
  if (file.recipient_id !== req.user.userId && file.sender_id !== req.user.userId) {
    return res.status(403).json({ error: 'Unauthorized' });
  }

  res.json({
    filename: file.filename,
    encryptedData: file.encrypted_data.toString('base64'),
    iv: file.iv,
    size: file.size
  });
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
