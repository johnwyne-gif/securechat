const express = require('express');
const multer = require('multer');
const jwt = require('jsonwebtoken');
const { all, get, run } = require('../db');

const router = express.Router();
const upload = multer({ 
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024 } // 10MB limit
});
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-in-production-please';

// Upload encrypted file
router.post('/upload', authenticateToken, upload.single('file'), (req, res) => {
  try {
    const { recipientId, iv } = req.body;
    const file = req.file;

    if (!file || !recipientId || !iv) {
      return res.status(400).json({ error: 'Missing fields' });
    }

    const result = run(
      'INSERT INTO files (sender_id, recipient_id, filename, encrypted_data, iv, size) VALUES (?, ?, ?, ?, ?, ?)',
      [req.user.userId, recipientId, file.originalname, Buffer.from(file.buffer), iv, file.size]
    );

    if (!result.success) {
      return res.status(500).json({ error: 'Failed to upload file' });
    }

    res.json({ success: true, fileId: result.lastInsertRowid });
  } catch (error) {
    console.error('Upload error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// Download encrypted file
router.get('/download/:fileId', authenticateToken, (req, res) => {
  const files = all('SELECT * FROM files WHERE id = ?', [req.params.fileId]);
  const file = files[0];
  
  if (!file) return res.status(404).json({ error: 'File not found' });
  if (file.recipient_id !== req.user.userId && file.sender_id !== req.user.userId) {
    return res.status(403).json({ error: 'Unauthorized' });
  }

  res.json({
    filename: file.filename,
    encryptedData: Buffer.from(file.encrypted_data).toString('base64'),
    iv: file.iv,
    size: file.size
  });
});

// List files for current user
router.get('/list', authenticateToken, (req, res) => {
  const files = all(
    `SELECT f.id, f.filename, f.size, f.timestamp, u.username as sender_name
     FROM files f
     JOIN users u ON f.sender_id = u.id
     WHERE f.recipient_id = ? OR f.sender_id = ?
     ORDER BY f.timestamp DESC`,
    [req.user.userId, req.user.userId]
  );
  res.json({ files });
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
