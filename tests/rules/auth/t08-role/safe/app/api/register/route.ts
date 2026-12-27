import { NextResponse } from "next/server";
import { db } from "@/lib/db";

export async function POST(request: Request) {
  const { email, role } = await request.json();
  await db.user.create({ data: { email, role: "user" } });
  await db.account.create({ data: { email, role: role === "seller" ? "seller" : "buyer" } });
  return NextResponse.json({ ok: true });
}

export async function PUT(request: Request) {
  const { email, role } = await request.json();
  if (!["buyer", "seller"].includes(role)) return new Response("Bad role", { status: 400 });
  await db.user.create({ data: { email, role } });
  return NextResponse.json({ ok: true });
}
