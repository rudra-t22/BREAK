import { auth } from "@clerk/nextjs/server";
import { desc } from "drizzle-orm";
import { db, harvests } from "@/db";

export async function GET() {
  return Response.json(await db.select().from(harvests).orderBy(desc(harvests.pressedAt)));
}

// stewards add a new harvest from the back office
export async function POST(req: Request) {
  const { userId } = await auth();
  if (!userId) return new Response("Sign in", { status: 401 });

  const { flower, jarCents } = await req.json();
  if (typeof flower !== "string" || !Number.isInteger(jarCents) || jarCents < 100) {
    return new Response("Flower and a price of at least 1.00", { status: 422 });
  }
  const [row] = await db.insert(harvests).values({ flower, jarCents }).returning();
  return Response.json(row, { status: 201 });
}
