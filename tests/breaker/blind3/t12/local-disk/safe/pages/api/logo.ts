import { writeFile } from "node:fs/promises";
import multer from "multer";
import type { NextApiRequest, NextApiResponse } from "next";

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 1_000_000, files: 1 },
  fileFilter: (_req, file, cb) => cb(null, file.mimetype === "image/png"),
});

export const config = { api: { bodyParser: false } };

function runMiddleware(req: any, res: any, fn: Function) {
  return new Promise<void>((resolve, reject) => fn(req, res, (err: unknown) => (err ? reject(err) : resolve())));
}

export default async function handler(req: NextApiRequest & { file?: Express.Multer.File }, res: NextApiResponse) {
  await runMiddleware(req, res, upload.single("logo"));
  if (!req.file) return res.status(400).json({ error: "Please upload a PNG" });

  await writeFile(`./public/logos/${crypto.randomUUID()}.png`, req.file.buffer);
  res.status(201).json({ ok: true });
}
