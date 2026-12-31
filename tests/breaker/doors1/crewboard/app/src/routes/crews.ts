import { Router } from "express";
import { z } from "zod";
import { requireAuth } from "../auth/auth0";
import { crewRole } from "../auth/membership";
import { prisma } from "../db";
import { HttpError, wrap } from "../errors";

export const crews = Router();
crews.use(requireAuth);

const crewBody = z.object({ name: z.string().min(2).max(80) });
const inviteBody = z.object({ userId: z.string(), role: z.enum(["guest", "member", "lead"]) });

crews.get(
  "/",
  wrap(async (req, res) => {
    const rows = await prisma.membership.findMany({
      where: { userId: req.user!.id },
      include: { crew: true },
    });
    res.json(rows.map((r) => r.crew));
  }),
);

crews.post(
  "/",
  wrap(async (req, res) => {
    const { name } = crewBody.parse(req.body);
    const crew = await prisma.crew.create({ data: { name } });
    await prisma.membership.create({
      data: { crewId: crew.id, userId: req.user!.id, role: "lead" },
    });
    res.status(201).json(crew);
  }),
);

crews.get(
  "/:crewId",
  crewRole(),
  wrap(async (req, res) => {
    const crew = await prisma.crew.findUnique({ where: { id: req.params.crewId } });
    res.json(crew);
  }),
);

crews.post(
  "/:crewId/invites",
  crewRole("lead"),
  wrap(async (req, res) => {
    const body = inviteBody.parse(req.body);
    const exists = await prisma.membership.findFirst({
      where: { crewId: req.params.crewId, userId: body.userId },
    });
    if (exists) throw new HttpError(409, "Already in the crew");
    const row = await prisma.membership.create({
      data: { crewId: req.params.crewId, ...body },
    });
    res.status(201).json(row);
  }),
);

crews.patch(
  "/:crewId",
  wrap(async (req, res) => {
    const { name } = crewBody.parse(req.body);
    const crew = await prisma.crew.update({ where: { id: req.params.crewId }, data: { name } });
    res.json(crew);
  }),
);

crews.delete(
  "/:crewId/members/:userId",
  crewRole("lead"),
  wrap(async (req, res) => {
    await prisma.membership.deleteMany({
      where: { crewId: req.params.crewId, userId: req.params.userId },
    });
    res.status(204).end();
  }),
);
