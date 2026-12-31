import { Router, type NextFunction, type Request, type Response } from "express";
import { cleared } from "../middleware/clearance";
import { orgRepo } from "../repositories/orgRepo";
import { FleetService } from "../services/fleetService";
import { droneBody } from "../validate";

export const orgsRouter = Router();
const fleet = new FleetService();

const wrap =
  (fn: (req: Request, res: Response) => Promise<unknown>) =>
  (req: Request, res: Response, next: NextFunction) => {
    fn(req, res).catch(next);
  };

orgsRouter.get("/:orgId/fleet", cleared, wrap(async (req, res) => {
  res.json(await fleet.list(req.params.orgId, req.pilot!.id));
}));

orgsRouter.post("/:orgId/fleet", cleared, wrap(async (req, res) => {
  const parsed = droneBody.safeParse(req.body);
  if (!parsed.success) return res.status(422).json(parsed.error.flatten());
  res.status(201).json(await fleet.add(req.params.orgId, req.pilot!.id, parsed.data));
}));

orgsRouter.get("/:orgId/logbook", cleared, wrap(async (req, res) => {
  if (!orgRepo.isMember(req.params.orgId, req.pilot!.id)) {
    return res.status(403).json({ error: "not on this organisation's roster" });
  }
  res.json(await orgRepo.logbook(req.params.orgId));
}));
