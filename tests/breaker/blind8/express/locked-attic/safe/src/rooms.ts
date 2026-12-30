import { Router } from "express";
import { z } from "zod";
import { handle, keeper, prisma } from "./context";

export const rooms = Router();

const RoomInput = z.object({
  name: z.string().min(2),
  story: z.string().max(5000),
  pricePerHead: z.number().int().positive(),
  maxPlayers: z.number().int().min(2).max(10),
});

rooms.get("/", handle(async (_req, res) => res.json(await prisma.room.findMany())));

rooms.post("/", keeper, handle(async (req, res) => {
  res.status(201).json(await prisma.room.create({ data: RoomInput.parse(req.body) }));
}));

rooms.put("/:id", keeper, handle(async (req, res) => {
  const data = RoomInput.partial().parse(req.body);
  res.json(await prisma.room.update({ where: { id: Number(req.params.id) }, data }));
}));

rooms.get("/:id/schedule", keeper, handle(async (req, res) => {
  res.json(await prisma.booking.findMany({ where: { roomId: Number(req.params.id) }, orderBy: { startsAt: "asc" } }));
}));
