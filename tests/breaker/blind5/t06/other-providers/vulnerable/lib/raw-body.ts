import type { NextApiRequest } from "next";

export async function rawBody(req: NextApiRequest): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buffer = Buffer.from(chunk);
    size += buffer.length;
    if (size > 1_000_000) throw new Error("Body too large");
    chunks.push(buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}
