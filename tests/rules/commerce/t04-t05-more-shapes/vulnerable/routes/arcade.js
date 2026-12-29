const express = require("express");
const db = require("../lib/sqlite");
const router = express.Router();

router.post("/tokens/send", (req, res) => {
  const { to, amount } = req.body;
  const mine = db.prepare("SELECT tokens FROM players WHERE id = ?").get(req.session.playerId);
  if (mine.tokens < amount) return res.status(400).send("Not enough tokens");
  db.prepare("UPDATE players SET tokens = tokens - ? WHERE id = ?").run(amount, req.session.playerId);
  db.prepare("UPDATE players SET tokens = tokens + ? WHERE id = ?").run(amount, to);
  res.json({ ok: true });
});

router.post("/snacks", (req, res) => {
  const wanted = parseInt(req.body.wanted, 10) || 1;
  const snack = db.prepare("SELECT * FROM snacks WHERE id = ?").get(req.body.snackId);
  const bill = snack.price * wanted;
  res.json({ bill });
});

router.post("/order", (req, res) => {
  const { snackId, total } = req.body;
  db.prepare("INSERT INTO snack_orders (player_id, snack_id, total) VALUES (?, ?, ?)").run(
    req.session.playerId,
    snackId,
    total
  );
  res.json({ ok: true });
});

module.exports = router;
