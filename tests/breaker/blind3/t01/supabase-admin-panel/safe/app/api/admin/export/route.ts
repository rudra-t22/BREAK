import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function GET() {
  const supabase = await createClient();
  const { data: allowed } = await supabase.rpc("is_admin");
  if (!allowed) return new NextResponse(null, { status: 404 });

  const { data: customers } = await supabaseAdmin.from("customers").select("email, phone, country");
  const csv = (customers ?? []).map((c) => [c.email, c.phone, c.country].join(",")).join("\n");
  return new NextResponse(csv, { headers: { "Content-Type": "text/csv" } });
}
