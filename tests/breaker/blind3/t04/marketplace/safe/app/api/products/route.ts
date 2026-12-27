import { NextRequest, NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function GET(request: NextRequest) {
  const maxPrice = Number(request.nextUrl.searchParams.get("maxPrice") ?? 1000);
  const { data } = await supabaseAdmin.from("products").select("id, name, price").lte("price", maxPrice);
  return NextResponse.json(data);
}
