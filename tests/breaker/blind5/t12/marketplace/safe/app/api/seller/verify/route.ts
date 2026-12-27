import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const db = createClient();
  const { data: { user } } = await db.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await request.formData();
  const document = form.get("document") as File | null;
  if (!document) return NextResponse.json({ error: "No document" }, { status: 400 });
  if (document.size > 10 * 1024 * 1024) return NextResponse.json({ error: "10 MB max" }, { status: 413 });
  const accepted = ["application/pdf", "image/jpeg", "image/png"];
  if (!accepted.includes(document.type)) return NextResponse.json({ error: "PDF, JPG or PNG" }, { status: 415 });

  await db.storage.from("seller-documents").upload(`${user.id}/identity`, document, { upsert: true, contentType: document.type });
  await db.from("seller_checks").insert({ user_id: user.id, status: "pending" });

  return NextResponse.json({ ok: true });
}
