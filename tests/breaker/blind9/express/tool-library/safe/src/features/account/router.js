import { Router } from "express";
import bcrypt from "bcryptjs";
import { sql } from "../../shared/database.js";
import { HttpProblem, wrap } from "../../shared/http.js";
import { issueCookie, requireNeighbour } from "../../shared/identity.js";

const router = Router();

router.post("/join", wrap(async (req, res) => {
  const { email, password, streetName } = req.body;
  if (typeof email !== "string" || typeof password !== "string" || password.length < 8) {
    throw new HttpProblem(400, "Email and a longer password are required");
  }
  const [row] = await sql("neighbours")
    .insert({ email: email.toLowerCase(), pw_hash: await bcrypt.hash(password, 11), street_name: String(streetName ?? "") })
    .returning("id");
  issueCookie(res, row.id);
  res.status(201).json({ id: row.id });
}));

router.post("/sign-in", wrap(async (req, res) => {
  const row = await sql("neighbours").where({ email: String(req.body.email).toLowerCase() }).first();
  if (!row || !(await bcrypt.compare(String(req.body.password), row.pw_hash))) {
    throw new HttpProblem(401, "Wrong email or password");
  }
  issueCookie(res, row.id);
  res.json({ id: row.id });
}));

router.get("/me", requireNeighbour, (req, res) => {
  const { pw_hash, ...visible } = req.neighbour;
  res.json(visible);
});

export default router;
