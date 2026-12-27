import { randomUUID } from "node:crypto";
import { copyFile } from "node:fs/promises";
import path from "node:path";
import formidable from "formidable";
import type { NextApiRequest, NextApiResponse } from "next";
import { getServerSession } from "next-auth";
import { authOptions } from "../../lib/auth-options";

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();

  const form = formidable({
    multiples: true,
    maxFiles: 8,
    maxFileSize: 5 * 1024 * 1024,
    filter: ({ mimetype }) => mimetype === "image/jpeg" || mimetype === "image/png",
  });
  const [, files] = await form.parse(req);

  const saved: string[] = [];
  for (const photo of files.photos ?? []) {
    const name = randomUUID() + (photo.mimetype === "image/png" ? ".png" : ".jpg");
    await copyFile(photo.filepath, path.join("public/gallery", name));
    saved.push(name);
  }

  res.status(200).json({ saved });
}
