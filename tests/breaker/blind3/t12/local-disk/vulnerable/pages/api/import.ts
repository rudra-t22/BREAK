import { copyFile } from "node:fs/promises";
import path from "node:path";
import formidable from "formidable";
import type { NextApiRequest, NextApiResponse } from "next";

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const [, files] = await formidable({ keepExtensions: true }).parse(req);
  const upload = files.file?.[0];
  if (!upload) return res.status(400).json({ error: "No file" });

  await copyFile(upload.filepath, path.join(process.cwd(), "public/imports", upload.newFilename));
  res.status(200).json({ url: `/imports/${upload.newFilename}` });
}
