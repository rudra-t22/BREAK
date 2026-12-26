import { NextResponse } from "next/server";
import { checkoutSchema } from "@/lib/validation";
import { startCheckout } from "@/lib/checkout";

export async function POST(req: Request) {
  const { eventId, email, tickets } = checkoutSchema.parse(await req.json());
  const chosen = tickets.filter((ticket) => ticket.quantity > 0);
  if (chosen.length === 0) {
    return NextResponse.json({ error: "Choose at least one ticket" }, { status: 400 });
  }
  return NextResponse.json({ url: await startCheckout(eventId, email, chosen) });
}
