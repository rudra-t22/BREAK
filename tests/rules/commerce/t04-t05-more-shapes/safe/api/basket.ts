import { z } from "zod";
import { db } from "../lib/db";
import { basketLines } from "../lib/schema";

const Line = z.object({
  candleId: z.string().uuid(),
  pieces: z.number().int().min(1),
});

export async function POST(req: Request) {
  const { candleId, pieces } = Line.parse(await req.json());
  await db.insert(basketLines).values({ candleId, pieces });
  return Response.json({ ok: true });
}
