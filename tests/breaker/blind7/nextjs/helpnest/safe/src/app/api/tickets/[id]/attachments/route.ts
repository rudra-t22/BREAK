import { auth } from "@clerk/nextjs/server";
import { put } from "@vercel/blob";
import { and, eq } from "drizzle-orm";
import { NextRequest, NextResponse } from "next/server";
import { db } from "@/db";
import { messages, tickets } from "@/db/schema";

const MAX_SIZE = 5_000_000;

// Looks at the first bytes, because the browser can send any type it likes
function detectType(bytes: Uint8Array) {
  const start = Buffer.from(bytes.subarray(0, 8)).toString("hex");
  if (start.startsWith("89504e470d0a1a0a")) return { ext: "png", mime: "image/png" };
  if (start.startsWith("ffd8ff")) return { ext: "jpg", mime: "image/jpeg" };
  if (start.startsWith("255044462d")) return { ext: "pdf", mime: "application/pdf" };
  return null;
}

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
  if (file.size > MAX_SIZE) return NextResponse.json({ error: "Files can be up to 5 MB" }, { status: 413 });

  const bytes = new Uint8Array(await file.arrayBuffer());
  const type = detectType(bytes);
  if (!type) return NextResponse.json({ error: "Only PNG, JPG and PDF files" }, { status: 415 });

  const blob = await put(`tickets/${ticketId}/attachment.${type.ext}`, Buffer.from(bytes), {
    access: "public",
    addRandomSuffix: true,
    contentType: type.mime,
  });
  await db.insert(messages).values({ ticketId, authorId: userId, body: "Sent an attachment", attachmentUrl: blob.url });

  return NextResponse.json({ url: blob.url });
}
