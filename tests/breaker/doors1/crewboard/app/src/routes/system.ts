import { Router } from "express";
import { requireAuth, requirePermission } from "../auth/auth0";
import { prisma } from "../db";
import { wrap } from "../errors";

export const system = Router();

system.get("/healthz", (_req, res) => {
  res.json({ ok: true });
});

system.get(
  "/admin/users",
  requireAuth,
  requirePermission("users:manage"),
  wrap(async (_req, res) => {
    res.json(await prisma.user.findMany({ take: 200 }));
  }),
);

system.post(
  "/admin/reindex",
  wrap(async (_req, res) => {
    await prisma.$executeRawUnsafe("REINDEX");
    res.status(202).json({ started: true });
  }),
);
