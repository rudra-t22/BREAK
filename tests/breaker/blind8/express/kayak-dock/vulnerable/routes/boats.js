const router = require("express").Router();
const db = require("../db");
const { requireLogin } = require("../middleware/auth");

const SORTS = { price: "hourly_cents", seats: "seats DESC", name: "name" };

router.get("/", (req, res) => {
  const order = Object.hasOwn(SORTS, req.query.sort) ? SORTS[req.query.sort] : SORTS.name;
  const boats = db.prepare(`SELECT * FROM boats WHERE in_service = 1 ORDER BY ${order}`).all();
  res.render("boats", { boats });
});

router.get("/boats/:id", (req, res) => {
  const boat = db.prepare("SELECT * FROM boats WHERE id = ?").get(req.params.id);
  if (!boat) return res.status(404).send("No such boat");
  const notes = db.prepare("SELECT author, body FROM trip_notes WHERE boat_id = ? ORDER BY id DESC").all(boat.id);
  res.render("boat", { boat, notes });
});

router.post("/boats/:id/notes", requireLogin, (req, res) => {
  const body = String(req.body.body || "").trim().slice(0, 600);
  if (body) {
    db.prepare("INSERT INTO trip_notes (boat_id, author, body) VALUES (?, ?, ?)").run(
      req.params.id,
      res.locals.user.email.split("@")[0],
      body
    );
  }
  res.redirect("/boats/" + encodeURIComponent(req.params.id));
});

module.exports = router;
