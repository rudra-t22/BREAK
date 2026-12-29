import { db } from "@/db";
import { posters } from "@/db/schema";
import CartPanel from "@/components/cart-panel";

export default async function Shop() {
  const all = await db.select().from(posters);

  return (
    <main>
      <h1>Inkwell Prints</h1>
      <CartPanel posters={all} />
    </main>
  );
}
