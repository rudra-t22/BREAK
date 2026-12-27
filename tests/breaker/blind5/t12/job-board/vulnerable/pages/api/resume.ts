import type { NextApiRequest, NextApiResponse } from "next";
import formidable from "formidable";
import fs from "fs/promises";
import path from "path";
import { randomUUID } from "crypto";
import { currentUser } from "@/lib/auth";
import { prisma } from "@/lib/prisma";

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const user = await currentUser(req, res);
  if (!user) return res.status(401).json({ message: "Login required" });

  const form = formidable({ keepExtensions: true });
  const [, files] = await form.parse(req);
  const resume = files.resume?.[0];
  if (!resume) return res.status(400).json({ message: "Attach your resume" });

  const fileName = `${Date.now()}_${path.basename(resume.originalFilename ?? "resume")}`;
  await fs.copyFile(resume.filepath, path.join(process.cwd(), "public/resumes", fileName));

  await prisma.candidate.update({ where: { userId: user.id }, data: { resumeUrl: `/resumes/${fileName}` } });
  res.status(200).json({ url: `/resumes/${fileName}` });
}
