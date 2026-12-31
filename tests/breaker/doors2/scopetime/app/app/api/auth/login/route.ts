import bcrypt from "bcryptjs";
import { NextResponse, type NextRequest } from "next/server";
import { astronomers } from "@/lib/db";
import { loginBody } from "@/lib/schemas";
import { COOKIE, mintSession } from "@/lib/session";

export async function POST(req: NextRequest) {
  const parsed = loginBody.safeParse(await req.json());
  if (!parsed.success) return NextResponse.json({ error: "bad body" }, { status: 422 });
  const who = [...astronomers.values()].find((a) => a.email === parsed.data.email);
  if (!who || !(await bcrypt.compare(parsed.data.password, who.passwordHash))) {
    return NextResponse.json({ error: "wrong email or password" }, { status: 401 });
  }
  const res = NextResponse.json({ ok: true });
  res.cookies.set(COOKIE, await mintSession(who), { httpOnly: true, secure: true, sameSite: "lax" });
  return res;
}
