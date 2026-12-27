import { eq } from "drizzle-orm";
import { db } from "@/db";
import { notes } from "@/db/schema";

type Context = { params: Promise<{ id: string }> };

export async function GET(_req: Request, context: Context) {
  const { id } = await context.params;
  const [note] = await db.select().from(notes).where(eq(notes.id, id));
  return Response.json(note);
}

export async function PUT(req: Request, context: Context) {
  const { id } = await context.params;
  const { text } = await req.json();
  await db
    .update(notes)
    .set({ text })
    .where(eq(notes.id, Number(id)));
  return Response.json({ ok: true });
}

export async function HEAD(_req: Request, context: Context) {
  const { id } = await context.params;
  const note = await db.query.notes.findFirst({ where: eq(notes.id, id) });
  return new Response(null, { status: note ? 200 : 404 });
}
