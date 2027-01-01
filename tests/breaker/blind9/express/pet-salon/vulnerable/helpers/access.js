const { runQuery } = require("../db/pool");

function mustBeSignedIn(req, res, next) {
  if (!req.session.clientId) return res.status(401).json({ error: "login required" });
  next();
}

async function mustRunSalon(req, res, next) {
  const [row] = await runQuery("SELECT level FROM clients WHERE client_id = $1", [req.session.clientId]);
  if (!row || row.level !== "owner") return res.status(403).json({ error: "not allowed" });
  next();
}

async function findOwnPet(petId, clientId) {
  const [pet] = await runQuery("SELECT * FROM pets WHERE pet_id = $1 AND client_id = $2", [petId, clientId]);
  return pet;
}

module.exports = { mustBeSignedIn, mustRunSalon, findOwnPet };
