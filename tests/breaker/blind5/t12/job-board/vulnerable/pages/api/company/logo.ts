import multer from "multer";
import fs from "fs";
import path from "path";
import { randomUUID } from "crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

const upload = multer({ storage: multer.memoryStorage() });

function run(req: any, res: any, middleware: any) {
  return new Promise<void>((resolve, reject) => {
    middleware(req, res, (err: unknown) => (err ? reject(err) : resolve()));
  });
}

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest & { file?: any }, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const user = await currentUser(req, res);
  if (!user) return res.status(401).end();

  await run(req, res, upload.single("logo"));
  if (!req.file) return res.status(400).end();

  const filename = `${Date.now()}-${path.basename(req.file.originalname)}`;
  fs.writeFileSync(path.join("public/logos", filename), req.file.buffer);

  await prisma.company.update({ where: { ownerId: user.id }, data: { logo: `/logos/${filename}` } });
  res.json({ ok: true });
}
