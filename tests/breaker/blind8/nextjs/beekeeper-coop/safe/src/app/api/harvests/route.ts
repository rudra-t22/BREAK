import { currentUser } from "@clerk/nextjs/server";
import { desc } from "drizzle-orm";
import { db, harvests } from "@/db";

export async function GET() {
  return Response.json(await db.select().from(harvests).orderBy(desc(harvests.pressedAt)));
}

// stewards add a new harvest from the back office
export async function POST(req: Request) {
  const user = await currentUser();
  if (user?.publicMetadata.role !== "steward") return new Response("Stewards only", { status: 403 });

  const { flower, jarCents } = await req.json();
  if (typeof flower !== "string" || !Number.isInteger(jarCents) || jarCents < 100) {
    return new Response("Flower and a price of at least 1.00", { status: 422 });
  }
  const [row] = await db.insert(harvests).values({ flower, jarCents }).returning();
  return Response.json(row, { status: 201 });
}
