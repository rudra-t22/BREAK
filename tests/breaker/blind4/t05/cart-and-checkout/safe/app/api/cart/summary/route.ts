import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function GET() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { data: rows } = await supabase
    .from("cart_items")
    .select("quantity, products(price_cents)")
    .eq("user_id", user.id);

  const count = rows?.reduce((sum, row) => sum + row.quantity, 0) ?? 0;
  return NextResponse.json({ count, rows });
}
