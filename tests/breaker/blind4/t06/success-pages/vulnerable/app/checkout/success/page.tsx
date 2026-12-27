import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export default async function SuccessPage({
  searchParams,
}: {
  searchParams: Promise<{ orderId?: string }>;
}) {
  const { orderId } = await searchParams;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || !orderId) redirect("/");

  await supabaseAdmin
    .from("orders")
    .update({ status: "paid" })
    .eq("id", orderId)
    .eq("user_id", user.id);

  return <h1>Thank you for your order!</h1>;
}
