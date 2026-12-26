import { NextResponse } from "next/server";
import { hash } from "bcryptjs";
import { db } from "@/lib/db";
import { supabaseAdmin } from "@/lib/supabase-admin";

export async function POST(request: Request) {
  const { email, password, role } = await request.json();
  if (!email || !role) return NextResponse.json({ error: "Missing fields" }, { status: 400 });
  const user = await db.user.create({
    data: {
      email,
      password: await hash(password, 10),
      role,
    },
  });
  return NextResponse.json({ id: user.id });
}

export async function PUT(request: Request) {
  const body = await request.json();
  await supabaseAdmin.from("profiles").upsert({
    id: body.id,
    is_admin: body.is_admin ?? false,
    user_role: body.role || "member",
  });
  return NextResponse.json({ ok: true });
}
