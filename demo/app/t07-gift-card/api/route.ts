import { db } from "../../../lib/t07/db";

export async function POST(request: Request) {
  const { code } = await request.json();
  const card = await db.giftCard.findUnique({ where: { code } });
  if (!card || card.used) {
    return Response.json({ message: "Invalid or already used" }, { status: 400 });
  }
  // Mark the gift card as used
  await db.giftCard.update({ where: { code }, data: { used: true } });
  return Response.json({ message: `You got $${card.amount}` });
}
