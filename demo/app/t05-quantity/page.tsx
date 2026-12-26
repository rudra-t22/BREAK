import { OrderForm } from "../../lib/t05/order-form";

export default function QuantityPage() {
  return (
    <main>
      <h1>Shop</h1>
      <OrderForm api="/t05-quantity/api" product="poster" />
      <OrderForm api="/t05-quantity/stickers" product="sticker" />
    </main>
  );
}
