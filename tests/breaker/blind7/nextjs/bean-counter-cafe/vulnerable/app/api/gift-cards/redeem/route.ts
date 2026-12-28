import { customerId } from "@/lib/auth";
import { run, select } from "@/lib/db";

type Card = { id: number; amount_cents: number; redeemed_by: number | null };

export async function POST(req: Request) {
  const me = await customerId();
  if (!me) return Response.json({ error: "Please log in" }, { status: 401 });

  const { code } = await req.json();
  const [card] = await select<Card>("SELECT id, amount_cents, redeemed_by FROM gift_cards WHERE code = ?", [String(code)]);
  if (!card || card.redeemed_by !== null) {
    return Response.json({ error: "This card is not valid" }, { status: 400 });
  }

  await run("UPDATE customers SET wallet_cents = wallet_cents + ? WHERE id = ?", [card.amount_cents, me]);
  await run("UPDATE gift_cards SET redeemed_by = ? WHERE id = ?", [me, card.id]);

  return Response.json({ added: card.amount_cents });
}
