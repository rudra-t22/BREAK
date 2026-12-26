import { headers } from "next/headers";
import { Webhook } from "svix";
import { supabaseAdmin } from "@/lib/supabase/admin";

type ClerkEvent = { type: string; data: { id: string } };

export async function POST(req: Request) {
  const h = await headers();
  const wh = new Webhook(process.env.CLERK_WEBHOOK_SECRET!);
  let event: ClerkEvent;
  try {
    event = wh.verify(await req.text(), {
      "svix-id": h.get("svix-id")!,
      "svix-timestamp": h.get("svix-timestamp")!,
      "svix-signature": h.get("svix-signature")!,
    }) as ClerkEvent;
  } catch {
    return new Response("Invalid signature", { status: 400 });
  }

  if (event.type === "user.deleted") {
    await supabaseAdmin.from("profiles").delete().eq("clerk_id", event.data.id);
  }
  return new Response(null, { status: 204 });
}
