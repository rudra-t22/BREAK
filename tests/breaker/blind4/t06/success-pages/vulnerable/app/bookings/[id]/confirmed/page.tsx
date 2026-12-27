import { notFound, redirect } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export default async function Confirmed(props: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ redirect_status?: string }>;
}) {
  const { id } = await props.params;
  const query = await props.searchParams;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) redirect("/login");

  const { data: booking } = await supabaseAdmin
    .from("bookings")
    .select("id, starts_at")
    .eq("id", id)
    .eq("guest_id", user.id)
    .single();
  if (!booking) notFound();

  if (query.redirect_status === "succeeded") {
    await supabaseAdmin.from("bookings").update({ payment_status: "paid" }).eq("id", booking.id);
  }

  return <p>See you on {new Date(booking.starts_at).toDateString()}.</p>;
}
