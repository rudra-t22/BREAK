import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(req: Request) {
  const { kind, code } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const call =
    kind === "gift"
      ? supabase.rpc("redeem_gift_code", { p_code: code })
      : kind === "promo"
        ? supabase.rpc("claim_promo", { p_code: code })
        : supabase.rpc("claim_first_upload_reward");

  const { data, error } = await call;
  if (error) return NextResponse.json({ error: "Could not redeem" }, { status: 400 });
  return NextResponse.json({ amount: data });
}
