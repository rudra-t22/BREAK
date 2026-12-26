import { OrderLookup } from "../../../lib/t02/order-lookup";

export default function FixedOrdersPage() {
  return <OrderLookup api="/t02-orders/fixed/api" />;
}
