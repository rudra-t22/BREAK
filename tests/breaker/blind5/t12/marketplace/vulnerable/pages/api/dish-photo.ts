import type { NextApiRequest, NextApiResponse } from "next";
import { writeFile } from "fs/promises";
import { randomUUID } from "crypto";
import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth-options";

export const config = { api: { bodyParser: { sizeLimit: "8mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).end();
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();

  const match = /^data:(.+?);base64,(.+)$/.exec(req.body.image ?? "");
  if (!match) return res.status(400).json({ error: "Bad image" });
  const [, mime, payload] = match;

  const fileName = `${randomUUID()}.${mime.split("/")[1]}`;
  await writeFile(`public/dishes/${fileName}`, Buffer.from(payload, "base64"));

  res.status(200).json({ url: `/dishes/${fileName}` });
}
