import { pool } from "@/lib/pg";
import { member } from "@/lib/session";

export async function POST(request) {
  const me = await member();
  const { pollId, choice } = await request.json();
  const before = await pool.query("SELECT 1 FROM poll_votes WHERE poll_id = $1 AND member_id = $2", [pollId, me.id]);
  if (before.rowCount > 0) return Response.json({ error: "One vote each" }, { status: 409 });
  await pool.query("INSERT INTO poll_votes (poll_id, member_id, choice) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING", [pollId, me.id, choice]);
  return Response.json({ ok: true });
}
