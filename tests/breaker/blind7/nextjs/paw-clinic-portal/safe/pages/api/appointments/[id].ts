import type { NextApiRequest, NextApiResponse } from "next";
import { getOwner } from "../../../lib/owner";
import prisma from "../../../lib/prisma";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const owner = await getOwner(req, res);
  if (!owner) return res.status(401).json({ message: "Please log in" });

  const id = Number(req.query.id);
  const existing = await prisma.appointment.findUnique({ where: { id }, include: { pet: true } });
  if (!existing || existing.pet.ownerId !== owner.id) {
    return res.status(404).json({ message: "Appointment not found" });
  }

  switch (req.method) {
    case "PUT": {
      const when = new Date(req.body.when);
      if (isNaN(when.getTime()) || when < new Date()) {
        return res.status(400).json({ message: "Choose a date in the future" });
      }
      const appointment = await prisma.appointment.update({ where: { id }, data: { when, reason: String(req.body.reason) } });
      return res.json(appointment);
    }
    case "DELETE": {
      await prisma.appointment.delete({ where: { id } });
      return res.status(204).end();
    }
    default:
      res.setHeader("Allow", "PUT, DELETE");
      return res.status(405).end();
  }
}
