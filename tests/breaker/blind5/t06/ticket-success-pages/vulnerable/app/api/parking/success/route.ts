import { NextRequest, NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function GET(req: NextRequest) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.redirect(new URL("/login", req.url));

  const sessionId = req.nextUrl.searchParams.get("session_id");
  const permitId = req.nextUrl.searchParams.get("permit");
  if (!sessionId || !permitId) {
    return NextResponse.redirect(new URL("/parking?error=missing", req.url));
  }

  const { error } = await supabaseAdmin
    .from("parking_permits")
    .update({ paid: true, stripe_session_id: sessionId })
    .eq("id", permitId)
    .eq("user_id", user.id);
  if (error) return NextResponse.redirect(new URL("/parking?error=db", req.url));

  return NextResponse.redirect(new URL("/parking?paid=1", req.url));
}
