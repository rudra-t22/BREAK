import Link from "next/link";
import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

export default async function SuccessPage({ searchParams }: { searchParams: { order_id?: string } }) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: order } = await supabase
    .from("orders")
    .select("status")
    .eq("id", searchParams.order_id ?? "")
    .eq("user_id", user.id)
    .maybeSingle();

  return (
    <main>
      <h1>{order?.status === "paid" ? "Payment successful!" : "We are confirming your payment"}</h1>
      <Link href="/tickets">View your tickets</Link>
    </main>
  );
}
