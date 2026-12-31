import type { RequestHandler } from "express";
import { prisma } from "../db";

const RANK = { guest: 0, member: 1, lead: 2 } as const;
export type CrewRole = keyof typeof RANK;

export function crewRole(minimum: CrewRole = "guest"): RequestHandler {
  return async (req, res, next) => {
    const membership = await prisma.membership.findFirst({
      where: { crewId: req.params.crewId, userId: req.user!.id },
    });
    if (!membership) {
      res.status(404).json({ error: "Crew not found" });
      return;
    }
    if (RANK[membership.role as CrewRole] < RANK[minimum]) {
      res.status(403).json({ error: "Your role is too low" });
      return;
    }
    next();
  };
}
