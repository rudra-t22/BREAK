import { db } from "@/lib/db";

// The middleware runs here too, but it only checks /admin.
export async function GET() {
  return Response.json(await db.order.findMany());
}
