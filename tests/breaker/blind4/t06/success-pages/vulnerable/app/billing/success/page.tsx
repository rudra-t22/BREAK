import { redirect } from "next/navigation";
import { stripe } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export default async function BillingSuccess({
  searchParams,
}: {
  searchParams: Promise<{ session_id?: string }>;
}) {
  const { session_id } = await searchParams;
  if (!session_id) redirect("/pricing");

  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const session = await stripe.checkout.sessions.retrieve(session_id);

  if (session) {
    await supabaseAdmin
      .from("profiles")
      .update({ is_pro: true, stripe_customer_id: session.customer as string })
      .eq("id", user.id);
  }

  return <p>You are now on the Pro plan.</p>;
}
