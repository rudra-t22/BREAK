import { auth } from "@clerk/nextjs/server";
import { put } from "@vercel/blob";
import { and, eq } from "drizzle-orm";
import { NextRequest, NextResponse } from "next/server";
import { db } from "@/db";
import { messages, tickets } from "@/db/schema";

export async function POST(req: NextRequest, ctx: { params: Promise<{ id: string }> }) {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const ticketId = Number((await ctx.params).id);
  const ticket = await db.query.tickets.findFirst({
    where: and(eq(tickets.id, ticketId), eq(tickets.customerId, userId)),
  });
  if (!ticket) return NextResponse.json({ error: "Ticket not found" }, { status: 404 });

  const file = (await req.formData()).get("file");
  if (!(file instanceof File)) return NextResponse.json({ error: "No file" }, { status: 400 });

  const blob = await put(`tickets/${ticketId}/${file.name}`, file, { access: "public", addRandomSuffix: true });
  await db.insert(messages).values({ ticketId, authorId: userId, body: "Sent an attachment", attachmentUrl: blob.url });

  return NextResponse.json({ url: blob.url });
}
