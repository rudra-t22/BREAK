import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const payload = await request.json();
  const eventName = payload.meta.event_name;

  if (eventName === "license_key_created") {
    const { key, user_email, activation_limit } = payload.data.attributes;
    await supabaseAdmin.from("licenses").insert({ key, email: user_email, activation_limit });
  }

  return NextResponse.json({ ok: true });
}
