const router = require("express").Router();
const db = require("../db");
const { requireLogin, requireStaff } = require("../middleware/auth");

router.get("/bookings", requireStaff, (req, res) => {
  res.json(db.prepare("SELECT b.*, u.email FROM bookings b JOIN users u ON u.id = b.user_id").all());
});

router.post("/boats/:id/rate", requireLogin, (req, res) => {
  const cents = Number(req.body.hourly_cents);
  if (!Number.isInteger(cents) || cents < 100) return res.status(400).send("Rate is too low");
  db.prepare("UPDATE boats SET hourly_cents = ? WHERE id = ?").run(cents, req.params.id);
  res.redirect("/boats/" + encodeURIComponent(req.params.id));
});

router.post("/boats/:id/retire", requireStaff, (req, res) => {
  db.prepare("UPDATE boats SET in_service = 0 WHERE id = ?").run(req.params.id);
  res.redirect("/");
});

module.exports = router;
