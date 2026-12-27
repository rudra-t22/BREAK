import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

export default async function OrdersPage() {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: orders } = await supabase.from("workbook_orders").select("id, copies, amount").eq("student_id", user.id);

  return (
    <ul>
      {orders?.map((o) => (
        <li key={o.id}>
          {o.copies} x workbook: {(o.amount / 100).toFixed(2)}
        </li>
      ))}
    </ul>
  );
}
