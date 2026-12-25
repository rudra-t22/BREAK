import { NextResponse } from "next/server";
import { requireUser } from "@/lib/auth";
import { db } from "@/lib/db";

const GREETINGS = ["Hi", "Hello", "Hey there"];

export async function POST(request: Request) {
  await requireUser();
  const { email } = await request.json();
  const greeting = GREETINGS[Math.floor(Math.random() * GREETINGS.length)];
  const accessCode = Math.random().toString(36).slice(2, 8).toUpperCase();
  await db.guestLogin.create({ data: { email, accessCode } });
  return NextResponse.json({ message: `${greeting}! Log in with ${accessCode}.` });
}
