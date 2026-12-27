import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json(null, { status: 401 });

  const { data: order } = await supabaseAdmin
    .from("orders")
    .select("id, total")
    .eq("id", id)
    .eq("user_id", user.id)
    .single();

  if (!order || order.total !== 0) {
    return NextResponse.json({ error: "payment required" }, { status: 402 });
  }

  await supabaseAdmin.from("orders").update({ payment_status: "paid" }).eq("id", order.id);
  return NextResponse.json({ ok: true });
}
