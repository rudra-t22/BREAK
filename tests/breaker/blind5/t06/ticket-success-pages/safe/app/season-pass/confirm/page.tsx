import { redirect } from "next/navigation";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export default async function Confirm({ searchParams }: { searchParams: { session_id: string } }) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const session = await stripe.checkout.sessions.retrieve(searchParams.session_id);

  if (session.payment_status === "paid" && session.client_reference_id === user.id) {
    await supabaseAdmin
      .from("season_passes")
      .update({ status: "paid" })
      .eq("id", session.metadata!.passId)
      .eq("status", "pending");
  }

  return <p>Thanks. Your season pass shows up once payment clears.</p>;
}
