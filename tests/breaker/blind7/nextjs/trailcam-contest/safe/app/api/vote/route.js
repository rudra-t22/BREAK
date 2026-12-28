import { db, first } from "~/lib/db";
import { getMember } from "~/lib/auth";

export async function POST(request) {
  const member = await getMember();
  if (!member) return Response.json({ error: "Log in to vote" }, { status: 401 });

  const { entryId } = await request.json();
  const entry = await first("SELECT id, member_id FROM entries WHERE id = ?", [Number(entryId)]);
  if (!entry) return Response.json({ error: "No such entry" }, { status: 404 });
  if (entry.member_id === member.id) return Response.json({ error: "Not for your own photo" }, { status: 400 });

  const added = await db.execute({
    sql: "INSERT INTO votes (entry_id, member_id) VALUES (?, ?) ON CONFLICT DO NOTHING",
    args: [entry.id, member.id],
  });
  if (added.rowsAffected === 0) return Response.json({ error: "You already voted" }, { status: 409 });

  await db.execute({ sql: "UPDATE entries SET votes = votes + 1 WHERE id = ?", args: [entry.id] });
  return Response.json({ ok: true });
}
