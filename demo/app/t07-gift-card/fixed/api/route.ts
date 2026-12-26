import { db } from "../../../../lib/t07/db";

// Fixed by hand: the check and the change are one step, so only one request can win.
export async function POST(request: Request) {
  const { code } = await request.json();
  const { count } = await db.giftCard.updateMany({
    where: { code, used: false },
    data: { used: true },
  });
  if (count === 0) {
    return Response.json({ message: "Invalid or already used" }, { status: 400 });
  }
  const card = await db.giftCard.findUnique({ where: { code } });
  return Response.json({ message: `You got $${card?.amount}` });
}
