import { customerId } from "@/lib/auth";
import { run, select } from "@/lib/db";

export async function POST(req: Request) {
  const me = await customerId();
  if (!me) return Response.json({ error: "Please log in" }, { status: 401 });

  const { code } = await req.json();
  const claimed = await run("UPDATE gift_cards SET redeemed_by = ? WHERE code = ? AND redeemed_by IS NULL", [me, String(code)]);
  if (claimed.affectedRows !== 1) {
    return Response.json({ error: "This card is not valid" }, { status: 400 });
  }

  const [card] = await select<{ amount_cents: number }>("SELECT amount_cents FROM gift_cards WHERE code = ?", [String(code)]);
  await run("UPDATE customers SET wallet_cents = wallet_cents + ? WHERE id = ?", [card.amount_cents, me]);

  return Response.json({ added: card.amount_cents });
}
