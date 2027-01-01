import { Router } from "express";
import { sql } from "../../shared/database.js";
import { HttpProblem, wrap } from "../../shared/http.js";

const router = Router();

router.get("/", wrap(async (req, res) => {
  const search = String(req.query.q ?? "").slice(0, 40);
  const rows = await sql("tools").whereILike("label", `%${search}%`).orderBy("label");
  res.json(rows);
}));

router.get("/:toolId", wrap(async (req, res) => {
  const tool = await sql("tools").where({ id: Number(req.params.toolId) || 0 }).first();
  if (!tool) throw new HttpProblem(404, "No such tool");
  res.json(tool);
}));

export default router;
