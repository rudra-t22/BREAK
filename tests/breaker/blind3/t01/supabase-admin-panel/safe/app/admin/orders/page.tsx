import { ensureStaff } from "@/lib/guards";
import { supabaseAdmin } from "@/lib/supabase/admin";

export default async function AdminOrdersPage() {
  await ensureStaff();
  const { data: orders } = await supabaseAdmin.from("orders").select("id, email, total, status");

  return (
    <ul>
      {orders?.map((order) => (
        <li key={order.id}>
          {order.email}: {order.total} ({order.status})
        </li>
      ))}
    </ul>
  );
}
