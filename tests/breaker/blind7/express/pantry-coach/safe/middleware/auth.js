const jwt = require('jsonwebtoken');
const User = require('../models/User');

exports.protect = async (req, res, next) => {
  const header = req.headers.authorization || '';
  try {
    const { id } = jwt.verify(header.replace('Bearer ', ''), process.env.JWT_SECRET);
    req.user = await User.findById(id).select('-password');
  } catch (err) {
    return res.status(401).json({ message: 'Not logged in' });
  }
  if (!req.user) return res.status(401).json({ message: 'Not logged in' });
  next();
};

exports.editorOnly = (req, res, next) => {
  if (req.user.role !== 'editor') return res.status(403).json({ message: 'Editors only' });
  next();
};
