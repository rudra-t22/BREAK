import { NextResponse } from "next/server";
import { currentUser } from "@/lib/auth";
import { writeOff } from "@/lib/inventory";

export async function POST(request: Request) {
  const user = await currentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { sku, amount, reason } = await request.json();
  await writeOff(user.id, sku, amount, String(reason));
  return NextResponse.json({ ok: true });
}
