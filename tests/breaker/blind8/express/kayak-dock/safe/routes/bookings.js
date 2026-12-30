const router = require("express").Router();
const db = require("../db");

const VEST_CENTS = 300;

router.get("/", (req, res) => {
  const rows = db.prepare("SELECT * FROM bookings WHERE user_id = ? ORDER BY day").all(res.locals.user.id);
  res.json(rows);
});

router.post("/", (req, res) => {
  const boat = db.prepare("SELECT * FROM boats WHERE id = ? AND in_service = 1").get(req.body.boat_id);
  if (!boat) return res.status(404).send("No such boat");
  const hours = parseInt(req.body.hours, 10);
  if (![1, 2, 4, 8].includes(hours)) return res.status(400).send("Pick 1, 2, 4 or 8 hours");
  const vests = parseInt(req.body.vests, 10) || 0;
  if (vests < 0 || vests > boat.seats) return res.status(400).send("One vest per seat at most");

  const total = boat.hourly_cents * hours + vests * VEST_CENTS;
  const made = db
    .prepare("INSERT INTO bookings (user_id, boat_id, day, hours, vests, total_cents, phone) VALUES (?,?,?,?,?,?,?)")
    .run(res.locals.user.id, boat.id, String(req.body.day), hours, vests, total, String(req.body.phone || ""));
  res.redirect("/bookings/" + made.lastInsertRowid);
});

router.get("/:id", (req, res) => {
  const booking = db
    .prepare("SELECT * FROM bookings WHERE id = ? AND user_id = ?")
    .get(req.params.id, res.locals.user.id);
  if (!booking) return res.status(404).send("No such booking");
  res.render("booking", { booking });
});

router.post("/:id/cancel", (req, res) => {
  const gone = db.prepare("DELETE FROM bookings WHERE id = ? AND user_id = ?").run(req.params.id, res.locals.user.id);
  if (!gone.changes) return res.status(404).send("No such booking");
  res.redirect("/bookings");
});

module.exports = router;
