import { Environment, EventName, Paddle } from "@paddle/paddle-node-sdk";
import { NextRequest, NextResponse } from "next/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

const paddle = new Paddle(process.env.PADDLE_API_KEY!, { environment: Environment.production });

export async function POST(req: NextRequest) {
  const signature = req.headers.get("paddle-signature");
  if (!signature) {
    return NextResponse.json({ error: "Missing signature" }, { status: 401 });
  }

  const event = await paddle.webhooks.unmarshal(
    await req.text(),
    process.env.PADDLE_WEBHOOK_SECRET!,
    signature,
  );

  if (event?.eventType === EventName.TransactionCompleted) {
    const custom = event.data.customData as { workspaceId: string };
    await supabaseAdmin
      .from("workspaces")
      .update({ plan: "business" })
      .eq("id", custom.workspaceId);
  }

  return NextResponse.json({ ok: true });
}
