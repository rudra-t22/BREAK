import { NextResponse } from "next/server";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

const attachment = z
  .instanceof(File)
  .refine((file) => file.size <= 10_000_000, "At most 10 MB")
  .refine((file) => ["application/pdf", "image/png"].includes(file.type), "Only PDF or PNG");

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const parsed = z.array(attachment).max(5).safeParse((await request.formData()).getAll("attachments"));
  if (!parsed.success) return NextResponse.json({ error: parsed.error.issues }, { status: 400 });

  const paths: string[] = [];
  for (const file of parsed.data) {
    const path = `${data.user.id}/${crypto.randomUUID()}`;
    await supabaseAdmin.storage.from("attachments").upload(path, file, { contentType: file.type });
    paths.push(path);
  }
  return NextResponse.json({ paths });
}
