import { OrderLookup } from "../../lib/t02/order-lookup";

export default function OrdersPage() {
  return <OrderLookup api="/t02-orders/api" />;
}
