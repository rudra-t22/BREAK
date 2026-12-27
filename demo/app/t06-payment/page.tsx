import { db } from "../../lib/t06/db";

type Props = { searchParams: Promise<{ success?: string; order?: string }> };

// Stripe sends the customer to /t06-payment?success=true&order=1001 after the payment
export default async function PaymentPage({ searchParams }: Props) {
  const { success, order: id = "1001" } = await searchParams;
  if (success === "true") {
    await db.order.update({ where: { id }, data: { status: "paid" } });
  }
  const order = await db.order.findUnique({ where: { id } });
  return (
    <main>
      <h1>Order {id}</h1>
      <p>{order?.status === "paid" ? "Thank you for your payment!" : "Not paid yet"}</p>
    </main>
  );
}
