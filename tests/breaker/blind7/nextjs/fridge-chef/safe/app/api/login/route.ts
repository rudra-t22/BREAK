import bcrypt from "bcryptjs";
import { NextResponse } from "next/server";
import { one } from "@/lib/db";
import { startSession } from "@/lib/session";

export async function POST(req: Request) {
  const { email, password } = await req.json();
  const user = await one<{ id: number; password_hash: string }>("SELECT id, password_hash FROM users WHERE email = $1", [email]);

  if (!user || !(await bcrypt.compare(String(password), user.password_hash))) {
    return NextResponse.json({ error: "Wrong email or password" }, { status: 401 });
  }
  await startSession(user.id);
  return NextResponse.json({ ok: true });
}
