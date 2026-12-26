import { NextResponse } from "next/server";

export async function POST(req: Request) {
  const { token } = await req.json();
  const form = new URLSearchParams({
    secret: process.env.TURNSTILE_SECRET_KEY!,
    response: String(token),
  });
  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    body: form,
  });
  const { success } = await res.json();
  return NextResponse.json({ ok: success }, { status: success ? 200 : 400 });
}
