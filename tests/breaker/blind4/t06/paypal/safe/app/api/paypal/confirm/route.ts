import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";
import { paypal } from "@/lib/paypal";

export async function POST(req: Request) {
  const { details, courseId } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  const { data: course } = await supabaseAdmin
    .from("courses")
    .select("price")
    .eq("id", courseId)
    .single();
  if (!course) return NextResponse.json({ error: "not found" }, { status: 404 });

  const order = await paypal(`/v2/checkout/orders/${encodeURIComponent(details.id)}`);
  const unit = order.purchase_units?.[0];
  if (
    order.status !== "COMPLETED" ||
    unit?.custom_id !== `${user.id}:${courseId}` ||
    unit.amount.currency_code !== "USD" ||
    Number(unit.amount.value) !== Number(course.price)
  ) {
    return NextResponse.json({ error: "payment incomplete" }, { status: 400 });
  }

  const { error } = await supabaseAdmin.from("enrollments").upsert({
    user_id: user.id,
    course_id: courseId,
    paid: true,
    transaction_id: order.id,
  });

  if (error) return NextResponse.json({ error: "failed" }, { status: 500 });
  return NextResponse.json({ enrolled: true });
}
