import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: Request) {
  const { details, courseId } = await req.json();
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return NextResponse.json({ error: "unauthorized" }, { status: 401 });

  if (details?.status !== "COMPLETED") {
    return NextResponse.json({ error: "payment incomplete" }, { status: 400 });
  }

  const { error } = await supabaseAdmin.from("enrollments").insert({
    user_id: user.id,
    course_id: courseId,
    paid: true,
    transaction_id: details.id,
  });

  if (error) return NextResponse.json({ error: "failed" }, { status: 500 });
  return NextResponse.json({ enrolled: true });
}
