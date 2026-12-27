import { NextRequest, NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

const PACKS: Record<string, number> = { small: 100, large: 1000 };

export async function GET(req: NextRequest) {
  const pack = req.nextUrl.searchParams.get("pack") ?? "small";
  const success = req.nextUrl.searchParams.get("success");
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.redirect(new URL("/login", req.url));

  if (success === "1" && PACKS[pack]) {
    await supabaseAdmin.rpc("add_credits", { uid: user.id, amount: PACKS[pack] });
  }

  return NextResponse.redirect(new URL("/dashboard", req.url));
}
