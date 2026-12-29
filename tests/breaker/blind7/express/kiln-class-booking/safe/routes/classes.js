const express = require('express');
const db = require('../db');
const { requireLogin } = require('../middleware/auth');

const router = express.Router();

router.get('/', (req, res) => {
  const classes = db.prepare('SELECT * FROM classes ORDER BY starts_at').all();
  res.render('classes', { classes });
});

router.get('/mine', requireLogin, (req, res) => {
  const bookings = db
    .prepare(
      `SELECT b.*, c.title, c.starts_at FROM bookings b
       JOIN classes c ON c.id = b.class_id
       WHERE b.member_id = ? ORDER BY c.starts_at`
    )
    .all(req.session.user.id);
  res.render('mine', { bookings });
});

router.get('/:id', (req, res) => {
  const pottery = db.prepare('SELECT * FROM classes WHERE id = ?').get(req.params.id);
  if (!pottery) return res.status(404).send('Class not found');
  const reviews = db
    .prepare(
      `SELECT r.body, m.name FROM reviews r JOIN members m ON m.id = r.member_id
       WHERE r.class_id = ? ORDER BY r.id DESC`
    )
    .all(pottery.id);
  res.render('class', { pottery, reviews });
});

router.post('/:id/book', requireLogin, (req, res) => {
  const pottery = db.prepare('SELECT * FROM classes WHERE id = ?').get(req.params.id);
  if (!pottery) return res.status(404).send('Class not found');

  const seats = Number(req.body.seats);
  if (!Number.isInteger(seats) || seats < 1 || seats > 6) {
    return res.status(400).send('Choose between 1 and 6 seats.');
  }
  const cost = seats * pottery.price_cents;
  const me = req.session.user.id;

  const book = db.transaction(() => {
    const { taken } = db
      .prepare("SELECT COALESCE(SUM(seats), 0) AS taken FROM bookings WHERE class_id = ? AND status = 'booked'")
      .get(pottery.id);
    const { credit_cents } = db.prepare('SELECT credit_cents FROM members WHERE id = ?').get(me);
    if (taken + seats > pottery.capacity) return 'This class is full.';
    if (credit_cents < cost) return 'Not enough studio credit.';

    db.prepare('UPDATE members SET credit_cents = credit_cents - ? WHERE id = ?').run(cost, me);
    db.prepare('INSERT INTO bookings (class_id, member_id, seats, cost_cents) VALUES (?, ?, ?, ?)').run(
      pottery.id, me, seats, cost
    );
    return null;
  });

  const problem = book.immediate();
  if (problem) return res.status(400).send(problem);
  res.redirect('/classes/mine');
});

// Studio policy: a cancelled place is not refunded, it only frees the wheel.
router.post('/bookings/:bookingId/cancel', requireLogin, (req, res) => {
  const result = db
    .prepare("UPDATE bookings SET status = 'cancelled' WHERE id = ? AND member_id = ?")
    .run(req.params.bookingId, req.session.user.id);
  if (result.changes === 0) return res.status(404).send('Booking not found');
  res.redirect('/classes/mine');
});

router.post('/:id/reviews', requireLogin, (req, res) => {
  const body = String(req.body.body || '').slice(0, 2000).trim();
  if (body) {
    db.prepare('INSERT INTO reviews (class_id, member_id, body) VALUES (?, ?, ?)').run(
      req.params.id, req.session.user.id, body
    );
  }
  res.redirect(`/classes/${encodeURIComponent(req.params.id)}`);
});

module.exports = router;
