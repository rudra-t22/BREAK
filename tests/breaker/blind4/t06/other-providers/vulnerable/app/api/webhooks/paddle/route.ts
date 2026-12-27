import { NextRequest, NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export async function POST(req: NextRequest) {
  const signature = req.headers.get("paddle-signature");
  if (!signature) {
    return NextResponse.json({ error: "Missing signature" }, { status: 401 });
  }

  const event = JSON.parse(await req.text());

  if (event.event_type === "transaction.completed") {
    await supabaseAdmin
      .from("workspaces")
      .update({ plan: "business" })
      .eq("id", event.data.custom_data.workspaceId);
  }

  return NextResponse.json({ ok: true });
}
