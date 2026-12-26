import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { createClient } from "@/lib/supabase/server";

export async function PUT(request: Request) {
  const supabase = await createClient();
  const { data: auth } = await supabase.auth.getUser();
  if (!auth.user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { full_name, avatar_url, bio } = await request.json();
  const { data, error } = await supabaseAdmin
    .from("profiles")
    .update({ full_name, avatar_url, bio })
    .eq("id", auth.user.id)
    .select("id, full_name, avatar_url, bio")
    .single();

  if (error) return NextResponse.json({ error: error.message }, { status: 400 });
  return NextResponse.json(data);
}
