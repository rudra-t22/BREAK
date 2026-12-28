import { auth } from "@clerk/nextjs/server";
import { NextRequest, NextResponse } from "next/server";
import { db } from "@/db";
import { messages, tickets } from "@/db/schema";
import { pickPriority } from "@/lib/triage";

export async function POST(req: NextRequest) {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const json = await req.json();
  const subject = String(json.subject ?? "").slice(0, 120);
  const body = String(json.body ?? "").slice(0, 4000);
  if (!subject || !body) return NextResponse.json({ error: "Subject and message are required" }, { status: 400 });

  const priority = await pickPriority(subject, body);
  const [ticket] = await db.insert(tickets).values({ customerId: userId, subject, priority }).returning();
  await db.insert(messages).values({ ticketId: ticket.id, authorId: userId, body });

  return NextResponse.json({ id: ticket.id }, { status: 201 });
}
