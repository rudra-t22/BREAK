import { select } from "@/lib/db";
import OrderForm from "./order-form";

export const dynamic = "force-dynamic";

export default async function Menu() {
  const drinks = await select<{ id: number; name: string; price_cents: number }>("SELECT * FROM drinks ORDER BY name");
  return (
    <main>
      <h1>What can we brew you?</h1>
      {drinks.map((d) => (
        <OrderForm key={d.id} drinkId={d.id} name={d.name} priceCents={d.price_cents} />
      ))}
    </main>
  );
}
