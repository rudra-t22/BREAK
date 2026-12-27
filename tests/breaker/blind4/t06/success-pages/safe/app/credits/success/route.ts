import { NextRequest, NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { stripe } from "@/lib/stripe";

const PACKS: Record<string, number> = { small: 100, large: 1000 };

export async function GET(req: NextRequest) {
  const sessionId = req.nextUrl.searchParams.get("session_id");
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user || !sessionId) return NextResponse.redirect(new URL("/login", req.url));

  const session = await stripe.checkout.sessions.retrieve(sessionId);
  const pack = session.metadata?.pack ?? "";

  if (session.payment_status !== "paid" || session.metadata?.userId !== user.id) {
    return NextResponse.redirect(new URL("/pricing", req.url));
  }

  const { error } = await supabaseAdmin
    .from("fulfilled_sessions")
    .insert({ session_id: session.id, user_id: user.id });

  if (!error && PACKS[pack]) {
    await supabaseAdmin.rpc("add_credits", { uid: user.id, amount: PACKS[pack] });
  }

  return NextResponse.redirect(new URL("/dashboard", req.url));
}
