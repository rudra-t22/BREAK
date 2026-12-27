import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json(null, { status: 401 });

  const { data } = await supabaseAdmin
    .from("orders")
    .select("id, status, payment_status, total")
    .eq("id", id)
    .eq("user_id", user.id)
    .single();
  return NextResponse.json(data);
}

export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json(null, { status: 401 });

  const { paymentStatus, shippingNote } = await req.json();

  const { data, error } = await supabaseAdmin
    .from("orders")
    .update({ payment_status: paymentStatus, shipping_note: shippingNote })
    .eq("id", id)
    .eq("user_id", user.id)
    .select()
    .single();

  if (error) return NextResponse.json({ error: "update failed" }, { status: 400 });
  return NextResponse.json(data);
}
