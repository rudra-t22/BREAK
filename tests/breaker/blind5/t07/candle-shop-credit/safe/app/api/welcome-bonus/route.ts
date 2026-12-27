import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Please log in" }, { status: 401 });

  const { data: claimed, error } = await supabaseAdmin
    .from("profiles")
    .update({ welcome_claimed: true })
    .eq("id", user.id)
    .eq("welcome_claimed", false)
    .select("id");
  if (error) return NextResponse.json({ error: "Try again" }, { status: 500 });
  if (!claimed.length) return NextResponse.json({ error: "Bonus already claimed" }, { status: 400 });

  await supabaseAdmin.rpc("add_store_credit", { target: user.id, cents: 500 });

  return NextResponse.json({ added: 500 });
}
