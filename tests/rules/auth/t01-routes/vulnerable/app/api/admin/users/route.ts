import { NextResponse } from "next/server";
import { createAdminClient } from "@/lib/supabase/admin";

export async function GET() {
  const supabaseAdmin = createAdminClient();
  const { data, error } = await supabaseAdmin.from("users").select("*");
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  return NextResponse.json(data);
}

export async function POST(request: Request) {
  const { email, role } = await request.json();
  if (!email || !["admin", "user"].includes(role)) {
    return NextResponse.json({ error: "Invalid role" }, { status: 400 });
  }
  const supabaseAdmin = createAdminClient();
  await supabaseAdmin.from("users").insert({ email, role });
  return NextResponse.json({ ok: true });
}
