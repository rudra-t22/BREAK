import Link from "next/link";
import { redirect } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export default async function SuccessPage({ searchParams }: { searchParams: { order_id?: string } }) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  if (searchParams.order_id) {
    await supabaseAdmin
      .from("orders")
      .update({ status: "paid" })
      .eq("id", searchParams.order_id)
      .eq("user_id", user.id);
  }

  return (
    <main>
      <h1>Payment successful!</h1>
      <Link href="/tickets">View your tickets</Link>
    </main>
  );
}
