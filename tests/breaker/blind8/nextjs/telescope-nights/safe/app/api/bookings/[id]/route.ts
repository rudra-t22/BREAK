import { NextResponse } from "next/server";
import { supabaseForUser, supabaseService } from "@/lib/supabase";

export async function DELETE(_req: Request, ctx: { params: Promise<{ id: string }> }) {
  const { id } = await ctx.params;
  const supabase = await supabaseForUser();
  const { data } = await supabase.auth.getUser();
  if (!data.user) return NextResponse.json({ error: "Please sign in" }, { status: 401 });

  // there is no delete policy, so cancelling goes through the service client
  const { error } = await supabaseService().from("bookings").delete().eq("id", id).eq("user_id", data.user.id);
  if (error) return NextResponse.json({ error: "Could not cancel" }, { status: 500 });
  return NextResponse.json({ ok: true });
}
