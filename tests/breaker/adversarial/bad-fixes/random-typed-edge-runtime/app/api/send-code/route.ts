import type { ServerRuntime } from "next";
import { sendCode } from "@/lib/email";

export const runtime: ServerRuntime = "edge";

export async function POST(req: Request) {
  const { email } = await req.json();
  const code = Math.floor(100000 + Math.random() * 900000).toString();
  await sendCode(email, code);
  return Response.json({ ok: true });
}
