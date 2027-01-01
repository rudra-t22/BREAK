const router = require("express").Router();
const { runQuery } = require("../db/pool");
const { mustBeSignedIn, findOwnPet } = require("../helpers/access");

const SERVICES = ["bath", "trim", "full-groom", "nails"];

router.use(mustBeSignedIn);

router.get("/", async (req, res) => {
  const visits = await runQuery(
    "SELECT v.* FROM visits v JOIN pets p ON p.pet_id = v.pet_id WHERE p.client_id = $1 ORDER BY v.visit_on",
    [req.session.clientId]
  );
  res.json(visits);
});

router.post("/", async (req, res) => {
  const { petId, service, visitOn } = req.body;
  const pet = await findOwnPet(Number(petId) || 0, req.session.clientId);
  if (!pet || !SERVICES.includes(service) || Number.isNaN(Date.parse(visitOn))) {
    return res.status(400).json({ error: "check the booking" });
  }
  const [visit] = await runQuery(
    "INSERT INTO visits (pet_id, service, visit_on) VALUES ($1, $2, $3) RETURNING *",
    [pet.pet_id, service, visitOn]
  );
  res.status(201).json(visit);
});

router.post("/:visitId/cancel", async (req, res) => {
  const rows = await runQuery(
    "UPDATE visits SET status = 'cancelled' WHERE visit_id = $1 AND pet_id IN (SELECT pet_id FROM pets WHERE client_id = $2) RETURNING visit_id",
    [Number(req.params.visitId) || 0, req.session.clientId]
  );
  if (!rows.length) return res.status(404).json({ error: "not found" });
  res.json({ ok: true });
});

module.exports = router;
