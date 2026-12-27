import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export const dynamic = "force-dynamic";

export async function GET() {
  const [{ count: users }, { data: orders }] = await Promise.all([
    supabaseAdmin.from("profiles").select("*", { count: "exact", head: true }),
    supabaseAdmin.from("orders").select("total").eq("status", "paid"),
  ]);
  const revenue = (orders ?? []).reduce((sum, order) => sum + order.total, 0);

  return NextResponse.json({ users, revenue });
}
