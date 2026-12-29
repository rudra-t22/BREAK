const db = require('../db');

function requireLogin(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  next();
}

function requireStaff(req, res, next) {
  if (!req.session.user) return res.redirect('/login');
  const row = db.prepare('SELECT is_staff FROM members WHERE id = ?').get(req.session.user.id);
  if (!row || !row.is_staff) return res.status(403).send('Staff only');
  next();
}

module.exports = { requireLogin, requireStaff };
