import { customerId } from "@/lib/auth";
import { run, select } from "@/lib/db";

export async function POST(req: Request) {
  const me = await customerId();
  if (!me) return Response.json({ error: "Please log in" }, { status: 401 });

  const { drinkId, cups } = await req.json();
  if (!Number.isInteger(cups) || cups < 1 || cups > 10) {
    return Response.json({ error: "Order 1 to 10 cups" }, { status: 400 });
  }
  const [drink] = await select<{ id: number; price_cents: number }>("SELECT id, price_cents FROM drinks WHERE id = ?", [Number(drinkId)]);
  if (!drink) return Response.json({ error: "We don't have that drink" }, { status: 404 });

  const total = drink.price_cents * cups;
  const paid = await run("UPDATE customers SET wallet_cents = wallet_cents - ? WHERE id = ? AND wallet_cents >= ?", [total, me, total]);
  if (paid.affectedRows === 0) return Response.json({ error: "Top up your wallet first" }, { status: 402 });

  const order = await run("INSERT INTO orders (customer_id, drink_id, cups, total_cents) VALUES (?, ?, ?, ?)", [me, drink.id, cups, total]);
  return Response.json({ orderId: order.insertId });
}
