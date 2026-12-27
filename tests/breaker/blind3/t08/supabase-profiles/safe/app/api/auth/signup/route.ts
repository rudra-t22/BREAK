import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(request: Request) {
  const { email, password, fullName, inviteToken } = await request.json();

  const { data: invite } = await supabaseAdmin
    .from("invites")
    .delete()
    .eq("token", inviteToken)
    .eq("email", email)
    .select("role")
    .maybeSingle();
  if (!invite) return NextResponse.json({ error: "Invalid invite" }, { status: 403 });

  const { data, error } = await supabaseAdmin.auth.admin.createUser({
    email,
    password,
    user_metadata: { full_name: fullName },
    app_metadata: { role: invite.role },
  });
  if (error) return NextResponse.json({ error: error.message }, { status: 400 });
  return NextResponse.json({ id: data.user.id }, { status: 201 });
}
