import { createClient } from "@/lib/supabase/server";
import { NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { isAdmin } from "@/lib/roles";

export async function GET() {
  const supabase = await createClient();
  await isAdmin(supabase);
  const { data } = await supabaseAdmin.from("profiles").select("*");
  return NextResponse.json(data);
}
