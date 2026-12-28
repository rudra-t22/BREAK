const express = require('express');
const bcrypt = require('bcryptjs');
const db = require('../db');

const router = express.Router();

router.get('/login', (req, res) => res.render('login', { error: null }));

router.post('/register', (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 10) {
    return res.status(400).render('login', { error: 'Please fill in every field (password: 10+ characters).' });
  }
  const exists = db.prepare('SELECT 1 FROM members WHERE email = ?').get(email.toLowerCase());
  if (exists) return res.status(400).render('login', { error: 'That email is already registered.' });

  const info = db
    .prepare('INSERT INTO members (name, email, password_hash) VALUES (?, ?, ?)')
    .run(name, email.toLowerCase(), bcrypt.hashSync(password, 11));
  req.session.regenerate(() => {
    req.session.user = { id: Number(info.lastInsertRowid), name };
    res.redirect('/classes');
  });
});

router.post('/login', (req, res) => {
  const member = db.prepare('SELECT * FROM members WHERE email = ?').get(String(req.body.email).toLowerCase());
  if (!member || !bcrypt.compareSync(String(req.body.password), member.password_hash)) {
    return res.status(401).render('login', { error: 'Wrong email or password.' });
  }
  req.session.regenerate(() => {
    req.session.user = { id: member.id, name: member.name };
    res.redirect('/classes');
  });
});

router.post('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login'));
});

module.exports = router;
