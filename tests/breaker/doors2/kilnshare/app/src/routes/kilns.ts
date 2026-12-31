import { Router } from "express";
import { firings, kilns, nextId, temperatures } from "../data/db";
import { keeper } from "../lib/doorkeeper";

export const kilnRouter = Router();

kilnRouter.get("/", (_req, res) => {
  res.json([...kilns.values()]);
});

kilnRouter.post("/", keeper.atLeast("manager"), (req, res) => {
  const { name, maxCelsius } = req.body ?? {};
  if (!name || !Number.isFinite(maxCelsius)) return res.status(422).end();
  const kiln = { id: nextId(), name, maxCelsius, lockedOut: false };
  kilns.set(kiln.id, kiln);
  res.status(201).json(kiln);
});

kilnRouter.post("/:kilnId/temperature", keeper.controller(), (req, res) => {
  const kiln = kilns.get(Number(req.params.kilnId));
  if (!kiln) return res.status(404).end();
  const celsius = Number(req.body?.celsius);
  temperatures.push({ kilnId: kiln.id, celsius, at: Date.now() });
  if (celsius > kiln.maxCelsius) kiln.lockedOut = true;
  res.json({ lockedOut: kiln.lockedOut });
});

kilnRouter.post("/:kilnId/abort", keeper.atLeast("Technician"), (req, res) => {
  const running = [...firings.values()].filter(
    (f) => f.kilnId === Number(req.params.kilnId) && f.state === "running",
  );
  running.forEach((f) => (f.state = "aborted"));
  res.json({ aborted: running.length });
});
