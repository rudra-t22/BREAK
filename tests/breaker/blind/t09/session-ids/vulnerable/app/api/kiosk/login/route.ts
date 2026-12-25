import { NextResponse } from "next/server";
import { db } from "@/lib/db";
import { verifyPassword } from "@/lib/password";

function uuid() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
  });
}

export async function POST(request: Request) {
  const { username, password } = await request.json();
  const user = await db.user.findUnique({ where: { username } });
  if (!user || !(await verifyPassword(password, user.passwordHash))) {
    return NextResponse.json({ error: "Invalid login" }, { status: 401 });
  }

  const session = await db.session.create({ data: { token: uuid(), userId: user.id } });
  const response = NextResponse.json({ ok: true });
  response.cookies.set("kiosk_session", session.token, { httpOnly: true, secure: true });
  return response;
}
