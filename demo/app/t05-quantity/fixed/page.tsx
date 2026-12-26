import { OrderForm } from "../../../lib/t05/order-form";

export default function FixedQuantityPage() {
  return (
    <main>
      <h1>Shop</h1>
      <OrderForm api="/t05-quantity/fixed/api" product="poster" />
    </main>
  );
}
