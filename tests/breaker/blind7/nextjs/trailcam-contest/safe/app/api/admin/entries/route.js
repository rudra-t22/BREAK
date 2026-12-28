import { db } from "~/lib/db";
import { getMember } from "~/lib/auth";

async function isRanger() {
  const member = await getMember();
  return member?.role === "ranger";
}

export async function GET() {
  if (!(await isRanger())) return Response.json({ error: "Rangers only" }, { status: 403 });

  const { rows } = await db.execute("SELECT e.*, m.email FROM entries e JOIN members m ON m.id = e.member_id ORDER BY votes DESC");
  return Response.json(rows);
}

export async function DELETE(request) {
  if (!(await isRanger())) return Response.json({ error: "Rangers only" }, { status: 403 });

  const id = Number(new URL(request.url).searchParams.get("id"));
  await db.batch([
    { sql: "DELETE FROM votes WHERE entry_id = ?", args: [id] },
    { sql: "DELETE FROM entries WHERE id = ?", args: [id] },
  ]);
  return Response.json({ removed: id });
}
