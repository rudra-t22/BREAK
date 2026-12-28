import { randomUUID } from "crypto";
import { copyFile, mkdir } from "fs/promises";
import path from "path";
import formidable from "formidable";
import type { NextApiRequest, NextApiResponse } from "next";
import { getOwner } from "../../../../lib/owner";
import prisma from "../../../../lib/prisma";

export const config = { api: { bodyParser: false } };

const STORAGE = path.join(process.cwd(), "storage");

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const owner = await getOwner(req, res);
  if (!owner) return res.status(401).json({ message: "Please log in" });

  const pet = await prisma.pet.findFirst({ where: { id: Number(req.query.petId), ownerId: owner.id } });
  if (!pet) return res.status(404).json({ message: "Pet not found" });

  const form = formidable({ maxFiles: 1 });
  const [, files] = await form.parse(req);
  const upload = files.document?.[0];
  if (!upload) return res.status(400).json({ message: "No document" });

  const name = randomUUID() + path.extname(upload.originalFilename ?? "");
  await mkdir(STORAGE, { recursive: true });
  await copyFile(upload.filepath, path.join(STORAGE, name));

  const document = await prisma.document.create({ data: { petId: pet.id, file: name } });
  return res.status(201).json(document);
}
