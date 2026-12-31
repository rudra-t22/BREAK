import { Router } from "express";
import { z } from "zod";
import { requireAuth, requirePermission } from "../auth/auth0";
import { crewRole } from "../auth/membership";
import { prisma } from "../db";
import { wrap } from "../errors";
import { completeTask, deleteTask, getTaskFor } from "../services/tasks";

export const tasks = Router();

const taskBody = z.object({ title: z.string().min(1).max(200), dueOn: z.string().optional() });

tasks.get(
  "/crews/:crewId/tasks",
  requireAuth,
  crewRole("guest"),
  wrap(async (req, res) => {
    const rows = await prisma.task.findMany({ where: { crewId: req.params.crewId } });
    res.json(rows);
  }),
);

tasks.post(
  "/crews/:crewId/tasks",
  requireAuth,
  crewRole("member"),
  wrap(async (req, res) => {
    const body = taskBody.parse(req.body);
    const task = await prisma.task.create({
      data: { ...body, crewId: req.params.crewId, createdBy: req.user!.id },
    });
    res.status(201).json(task);
  }),
);

tasks.get(
  "/tasks/:taskId",
  requireAuth,
  wrap(async (req, res) => {
    res.json(await getTaskFor(req.params.taskId, req.user!.id));
  }),
);

tasks.post(
  "/tasks/:taskId/complete",
  requireAuth,
  wrap(async (req, res) => {
    res.json(await completeTask(req.params.taskId, req.user!.id));
  }),
);

tasks.delete(
  "/tasks/:taskId",
  requireAuth,
  wrap(async (req, res) => {
    await deleteTask(req.params.taskId);
    res.status(204).end();
  }),
);

tasks.get(
  "/reports/workload",
  requireAuth,
  requirePermission("reports:read"),
  wrap(async (_req, res) => {
    const rows = await prisma.task.groupBy({ by: ["crewId"], _count: true, where: { done: false } });
    res.json(rows);
  }),
);
