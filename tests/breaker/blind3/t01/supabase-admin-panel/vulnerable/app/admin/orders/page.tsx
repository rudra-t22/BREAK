import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export default async function AdminOrdersPage() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) redirect("/login");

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
