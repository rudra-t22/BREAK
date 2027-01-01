const router = require("express").Router();
const { runQuery } = require("../db/pool");
const { mustBeSignedIn, mustRunSalon } = require("../helpers/access");
const { dayBoard } = require("../views/dayBoard");

router.use(mustBeSignedIn);

router.get("/today", mustRunSalon, async (req, res) => {
  const visits = await runQuery(
    "SELECT v.visit_id, v.service, v.status, p.pet_name, p.care_notes, c.full_name FROM visits v JOIN pets p ON p.pet_id = v.pet_id JOIN clients c ON c.client_id = p.client_id WHERE v.visit_on::date = current_date ORDER BY v.visit_on"
  );
  res.type("html").send(dayBoard(visits));
});

router.get("/clients", mustRunSalon, async (req, res) => {
  res.json(await runQuery("SELECT client_id, email, full_name, level FROM clients ORDER BY full_name"));
});

router.post("/visits/:visitId/status", mustRunSalon, async (req, res) => {
  const status = ["confirmed", "done", "cancelled"].find((s) => s === req.body.status);
  if (!status) return res.status(400).json({ error: "unknown status" });
  await runQuery("UPDATE visits SET status = $1 WHERE visit_id = $2", [status, Number(req.params.visitId) || 0]);
  res.json({ ok: true });
});

module.exports = router;
