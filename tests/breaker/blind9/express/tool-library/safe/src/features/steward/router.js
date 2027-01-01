import { Router } from "express";
import { sql } from "../../shared/database.js";
import { HttpProblem, wrap } from "../../shared/http.js";
import { requireNeighbour, stewardGate } from "../../shared/identity.js";

const router = Router();
router.use(requireNeighbour);

router.post("/tools", stewardGate, wrap(async (req, res) => {
  const { label, dailyFeeCents, depositCents } = req.body;
  if (!label || !(dailyFeeCents >= 0) || !(depositCents >= 0)) throw new HttpProblem(400, "Missing fields");
  const [tool] = await sql("tools")
    .insert({ label: String(label), daily_fee_cents: dailyFeeCents, deposit_cents: depositCents })
    .returning("*");
  res.status(201).json(tool);
}));

router.delete("/tools/:toolId", stewardGate, wrap(async (req, res) => {
  await sql("tools").where({ id: Number(req.params.toolId) || 0 }).del();
  res.sendStatus(204);
}));

router.post("/top-up", stewardGate, wrap(async (req, res) => {
  const cents = Number(req.body.cents);
  if (!Number.isInteger(cents) || cents < 100 || cents > 20000) throw new HttpProblem(400, "Between 1 and 200");
  await sql("neighbours").where({ id: Number(req.body.neighbourId) || 0 }).increment("balance_cents", cents);
  res.sendStatus(204);
}));

router.get("/overdue", stewardGate, wrap(async (_req, res) => {
  const rows = await sql("loans")
    .join("neighbours", "neighbours.id", "loans.neighbour_id")
    .whereNull("returned_at")
    .select("loans.id", "loans.days", "loans.created_at", "neighbours.email");
  res.json(rows);
}));

export default router;
