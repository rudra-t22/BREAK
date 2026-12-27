import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function PATCH(request: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const body = await request.json();
  const quantity = Math.floor(Number(body.quantity));
  if (!Number.isFinite(quantity)) {
    return NextResponse.json({ error: "Invalid quantity" }, { status: 400 });
  }

  if (quantity <= 0) {
    await supabase.from("cart_items").delete().eq("id", id).eq("user_id", user.id);
    return NextResponse.json({ ok: true });
  }

  const { error } = await supabase
    .from("cart_items")
    .update({ quantity })
    .eq("id", id)
    .eq("user_id", user.id);

  if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  return NextResponse.json({ ok: true });
}
