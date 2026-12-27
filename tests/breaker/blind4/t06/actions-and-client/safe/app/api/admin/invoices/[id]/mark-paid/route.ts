import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (user?.app_metadata.role !== "admin") {
    return NextResponse.json({ error: "forbidden" }, { status: 403 });
  }

  await supabaseAdmin
    .from("invoices")
    .update({ state: "paid", method: "bank_transfer", recorded_by: user.id })
    .eq("id", id);

  return NextResponse.json({ ok: true });
}
