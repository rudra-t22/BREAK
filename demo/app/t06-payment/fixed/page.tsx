import { db } from "../../../lib/t06/db";

type Props = { searchParams: Promise<{ order?: string }> };

// Fixed by hand: this page only shows the status. Only the webhook can change it.
export default async function FixedPaymentPage({ searchParams }: Props) {
  const { order: id = "1001" } = await searchParams;
  const order = await db.order.findUnique({ where: { id } });
  return (
    <main>
      <h1>Order {id}</h1>
      <p>{order?.status === "paid" ? "Thank you for your payment!" : "Not paid yet"}</p>
    </main>
  );
}
