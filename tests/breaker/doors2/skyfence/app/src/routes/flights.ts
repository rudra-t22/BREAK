import { Router } from "express";
import { cleared, towerOnly } from "../middleware/clearance";
import { flights } from "../repositories/store";
import * as flightService from "../services/flightService";
import { flightBody } from "../validate";

export const flightsRouter = Router();

flightsRouter.get("/", cleared, (req, res) => {
  res.json(flightService.mine(req.pilot!.id));
});

flightsRouter.post("/", cleared, (req, res) => {
  const parsed = flightBody.safeParse(req.body);
  if (!parsed.success) return res.status(422).json(parsed.error.flatten());
  const { zoneId, startsAt, minutes } = parsed.data;
  const outcome = flightService.request(req.pilot!.id, zoneId, startsAt, minutes);
  if ("error" in outcome) return res.status(409).json(outcome);
  res.status(201).json(outcome.flight);
});

flightsRouter.get("/:flightId", cleared, (req, res) => {
  const flight = flights.get(req.params.flightId);
  if (!flight || flight.pilotId !== req.pilot!.id) {
    return res.status(404).json({ error: "no such flight" });
  }
  res.json(flight);
});

flightsRouter.post("/:flightId/approve", towerOnly, (req, res) => {
  const flight = flights.get(req.params.flightId);
  if (!flight) return res.status(404).json({ error: "no such flight" });
  flight.status = "approved";
  res.json(flight);
});

flightsRouter.delete("/:flightId", (req, res) => {
  const flight = flights.get(req.params.flightId);
  if (!flight) return res.status(404).json({ error: "no such flight" });
  if (req.pilot && flight.pilotId !== req.pilot.id) {
    return res.status(403).json({ error: "not your flight" });
  }
  flight.status = "cancelled";
  res.json(flight);
});
