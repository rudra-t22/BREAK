import { getSignedInUser } from "../../../../../lib/t01/session";
import { db } from "../../../../../lib/t02/db";

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const user = await getSignedInUser();
  if (!user) return Response.json({ error: "Please sign in" }, { status: 401 });
  const { id } = await params;
  // Fixed by hand: somebody else's order looks the same as one that doesn't exist.
  const order = await db.order.findFirst({ where: { id, userId: user.id } });
  if (!order) return Response.json({ error: "Order not found" }, { status: 404 });
  return Response.json(order);
}
