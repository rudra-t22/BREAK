import { Router } from "express";
import { sql } from "../../shared/database.js";
import { HttpProblem, wrap } from "../../shared/http.js";
import { requireNeighbour } from "../../shared/identity.js";
import { borrowTool, giveBack } from "./service.js";

const router = Router();
router.use(requireNeighbour);

router.get("/", wrap(async (req, res) => {
  res.json(await sql("loans").where({ neighbour_id: req.neighbour.id }).orderBy("created_at", "desc"));
}));

router.post("/", wrap(async (req, res) => {
  const loan = await borrowTool(req.neighbour, req.body);
  res.status(201).json(loan);
}));

router.get("/:loanId", wrap(async (req, res) => {
  const loan = await sql("loans").where({ id: Number(req.params.loanId) || 0, neighbour_id: req.neighbour.id }).first();
  if (!loan) throw new HttpProblem(404, "No such loan");
  res.json(loan);
}));

router.patch("/:loanId/pickup-note", wrap(async (req, res) => {
  const note = String(req.body.note ?? "").slice(0, 140);
  const changed = await sql("loans")
    .where({ id: Number(req.params.loanId) || 0, neighbour_id: req.neighbour.id })
    .update({ pickup_note: note });
  if (!changed) throw new HttpProblem(404, "No such loan");
  res.sendStatus(204);
}));

router.post("/:loanId/return", wrap(async (req, res) => {
  await giveBack(req.neighbour, Number(req.params.loanId) || 0);
  res.sendStatus(204);
}));

export default router;
