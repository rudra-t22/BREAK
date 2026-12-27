import { writeFile } from "node:fs/promises";
import multer from "multer";
import type { NextApiRequest, NextApiResponse } from "next";

const upload = multer({ storage: multer.memoryStorage() });

export const config = { api: { bodyParser: false } };

function runMiddleware(req: any, res: any, fn: Function) {
  return new Promise<void>((resolve, reject) => fn(req, res, (err: unknown) => (err ? reject(err) : resolve())));
}

export default async function handler(req: NextApiRequest & { file?: Express.Multer.File }, res: NextApiResponse) {
  await runMiddleware(req, res, upload.single("logo"));
  if (!req.file) return res.status(400).json({ error: "No logo" });

  const extension = req.file.originalname.split(".").pop()?.replace(/\W/g, "");
  await writeFile(`./public/logos/${crypto.randomUUID()}.${extension}`, req.file.buffer);
  res.status(201).json({ ok: true });
}
