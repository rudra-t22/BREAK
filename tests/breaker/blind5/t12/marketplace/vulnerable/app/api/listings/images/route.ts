import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const db = createClient();
  const { data: { user } } = await db.auth.getUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const form = await request.formData();
  const files = form.getAll("images").filter((f): f is File => f instanceof File);

  for (const [index, file] of files.entries()) {
    const location = `${user.id}/${crypto.randomUUID()}-${index}-${file.name}`;
    const { error } = await db.storage.from("listing-images").upload(location, file, { contentType: file.type });
    if (error) return NextResponse.json({ error: error.message }, { status: 500 });
  }

  return NextResponse.json({ ok: true });
}
