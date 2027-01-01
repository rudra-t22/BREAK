const router = require("express").Router();
const { runQuery } = require("../db/pool");
const { mustBeSignedIn, findOwnPet } = require("../helpers/access");

router.use(mustBeSignedIn);

router.get("/", async (req, res) => {
  res.json(await runQuery("SELECT * FROM pets WHERE client_id = $1 ORDER BY pet_name", [req.session.clientId]));
});

router.post("/", async (req, res) => {
  const { petName, breed, careNotes } = req.body;
  if (!petName) return res.status(400).json({ error: "name your pet" });
  const [pet] = await runQuery(
    "INSERT INTO pets (client_id, pet_name, breed, care_notes) VALUES ($1, $2, $3, $4) RETURNING *",
    [req.session.clientId, petName, breed || null, careNotes || ""]
  );
  res.status(201).json(pet);
});

router.get("/:petId", async (req, res) => {
  const pet = await findOwnPet(Number(req.params.petId) || 0, req.session.clientId);
  if (!pet) return res.status(404).json({ error: "not found" });
  res.json(pet);
});

router.put("/:petId", async (req, res) => {
  const { petName, breed, careNotes } = req.body;
  const rows = await runQuery("UPDATE pets SET pet_name = $1, breed = $2, care_notes = $3 WHERE pet_id = $4 AND client_id = $5 RETURNING *", [petName, breed, careNotes || "", Number(req.params.petId) || 0, req.session.clientId]);
  if (!rows.length) return res.status(404).json({ error: "not found" });
  res.json(rows[0]);
});

router.delete("/:petId", async (req, res) => {
  const pet = await findOwnPet(Number(req.params.petId) || 0, req.session.clientId);
  if (!pet) return res.status(404).json({ error: "not found" });
  await runQuery("DELETE FROM pets WHERE pet_id = $1", [pet.pet_id]);
  res.status(204).end();
});

module.exports = router;
