import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const files = (await request.formData()).getAll("attachments") as File[];
  const paths: string[] = [];
  for (const file of files) {
    const path = `${data.user.id}/${crypto.randomUUID()}`;
    const buffer = Buffer.from(await file.arrayBuffer());
    await supabaseAdmin.storage.from("attachments").upload(path, buffer, { contentType: file.type });
    paths.push(path);
  }
  return NextResponse.json({ paths });
}
