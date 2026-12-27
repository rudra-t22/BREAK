import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { imageExtension } from "@/lib/images";

export async function PUT(req: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return new NextResponse(null, { status: 401 });

  const form = await req.formData();
  const logo = form.get("logo");
  if (!(logo instanceof File) || !imageExtension(logo)) {
    return NextResponse.json({ error: "Please upload an image" }, { status: 400 });
  }

  const bytes = Buffer.from(await logo.arrayBuffer());
  const { data, error } = await supabase.storage
    .from("logos")
    .upload(`${user.id}/logo`, bytes, { contentType: logo.type, upsert: true });
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });

  return NextResponse.json(data);
}
