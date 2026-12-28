import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "Please sign in" }, { status: 401 });

  const { data, error } = await supabaseAdmin
    .from("listings")
    .delete()
    .eq("id", id)
    .eq("owner_id", user.id)
    .select("photo_path")
    .single();
  if (error) return NextResponse.json({ error: "Not found" }, { status: 404 });

  if (data.photo_path?.startsWith(`${user.id}/`)) {
    await supabaseAdmin.storage.from("plant-photos").remove([data.photo_path]);
  }
  return NextResponse.json({ ok: true });
}
