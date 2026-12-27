import { copyFile } from "node:fs/promises";
import path from "node:path";
import formidable from "formidable";
import type { NextApiRequest, NextApiResponse } from "next";

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const form = formidable({
    maxFiles: 1,
    maxFileSize: 5 * 1024 * 1024,
    filter: ({ mimetype }) => mimetype === "text/csv",
  });
  const [, files] = await form.parse(req);
  const upload = files.file?.[0];
  if (!upload) return res.status(400).json({ error: "Please upload a CSV file" });

  await copyFile(upload.filepath, path.join(process.cwd(), "data/imports", `${upload.newFilename}.csv`));
  res.status(200).json({ ok: true });
}
