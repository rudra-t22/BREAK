import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { fulfilOrder } from "@/lib/fulfil";

export async function POST(req: Request) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new NextResponse(null, { status: 401 });

  const { orderId } = await req.json();
  const order = await fulfilOrder(orderId, user.id);
  return NextResponse.json({ status: order.status });
}
