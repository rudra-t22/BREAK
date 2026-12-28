const express = require('express');
const db = require('../db');
const { requireLogin, requireStaff } = require('../middleware/auth');

const router = express.Router();

router.get('/roster', requireLogin, (req, res) => {
  const rows = db
    .prepare(
      `SELECT c.title, c.starts_at, m.name, m.email, b.seats, b.status
       FROM bookings b
       JOIN classes c ON c.id = b.class_id
       JOIN members m ON m.id = b.member_id
       ORDER BY c.starts_at, m.name`
    )
    .all();
  res.render('roster', { rows });
});

router.post('/classes', requireStaff, (req, res) => {
  const { title, starts_at } = req.body;
  const capacity = Number(req.body.capacity);
  const price = Math.round(Number(req.body.price) * 100);
  if (!title || !starts_at || !(capacity > 0) || !(price > 0)) return res.status(400).send('Check the form');
  db.prepare('INSERT INTO classes (title, starts_at, capacity, price_cents) VALUES (?, ?, ?, ?)').run(
    title, starts_at, capacity, price
  );
  res.redirect('/staff/roster');
});

module.exports = router;
