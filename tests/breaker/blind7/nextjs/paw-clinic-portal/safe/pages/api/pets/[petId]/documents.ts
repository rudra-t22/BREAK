import { randomUUID } from "crypto";
import { copyFile, mkdir } from "fs/promises";
import path from "path";
import formidable from "formidable";
import type { NextApiRequest, NextApiResponse } from "next";
import { getOwner } from "../../../../lib/owner";
import prisma from "../../../../lib/prisma";

export const config = { api: { bodyParser: false } };

const STORAGE = path.join(process.cwd(), "storage");
const ALLOWED = new Map([
  ["application/pdf", ".pdf"],
  ["image/jpeg", ".jpg"],
  ["image/png", ".png"],
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const owner = await getOwner(req, res);
  if (!owner) return res.status(401).json({ message: "Please log in" });

  const pet = await prisma.pet.findFirst({ where: { id: Number(req.query.petId), ownerId: owner.id } });
  if (!pet) return res.status(404).json({ message: "Pet not found" });

  const form = formidable({
    maxFiles: 1,
    maxFileSize: 8 * 1024 * 1024,
    filter: ({ mimetype }) => ALLOWED.has(mimetype ?? ""),
  });

  let files: formidable.Files;
  try {
    [, files] = await form.parse(req);
  } catch {
    return res.status(413).json({ message: "Documents can be up to 8 MB" });
  }
  const upload = files.document?.[0];
  const extension = ALLOWED.get(upload?.mimetype ?? "");
  if (!upload || !extension) return res.status(415).json({ message: "Send a PDF, JPG or PNG" });

  const name = randomUUID() + extension;
  await mkdir(STORAGE, { recursive: true });
  await copyFile(upload.filepath, path.join(STORAGE, name));

  const document = await prisma.document.create({ data: { petId: pet.id, file: name } });
  return res.status(201).json(document);
}
