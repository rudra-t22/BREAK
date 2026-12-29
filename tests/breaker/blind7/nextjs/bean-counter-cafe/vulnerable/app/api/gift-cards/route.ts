import { customerId } from "@/lib/auth";
import { run } from "@/lib/db";

export async function POST(req: Request) {
  const me = await customerId();
  if (!me) return Response.json({ error: "Please log in" }, { status: 401 });

  // The buyer picks the value of the card and pays exactly that from the wallet
  const { amount } = await req.json();
  if (!Number.isInteger(amount) || amount < 5 || amount > 200) {
    return Response.json({ error: "Choose between $5 and $200" }, { status: 400 });
  }
  const cents = amount * 100;

  const paid = await run("UPDATE customers SET wallet_cents = wallet_cents - ? WHERE id = ? AND wallet_cents >= ?", [cents, me, cents]);
  if (paid.affectedRows === 0) return Response.json({ error: "Top up your wallet first" }, { status: 402 });

  const card = await run("INSERT INTO gift_cards (amount_cents, bought_by) VALUES (?, ?)", [cents, me]);
  const code = `BEAN-${String(card.insertId).padStart(6, "0")}`;
  await run("UPDATE gift_cards SET code = ? WHERE id = ?", [code, card.insertId]);

  return Response.json({ code });
}
