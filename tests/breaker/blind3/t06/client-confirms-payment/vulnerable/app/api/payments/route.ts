import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function PATCH(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { orderId, result } = await request.json();
  const paid = result.paymentIntent?.status === "succeeded";
  await supabaseAdmin
    .from("orders")
    .update({ payment_status: paid ? "paid" : "failed" })
    .eq("id", orderId)
    .eq("user_id", data.user.id);
  return NextResponse.json({ paid });
}
