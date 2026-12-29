import { pool } from "../lib/db";
import { currentUser } from "../lib/auth";

// Raw SQL: the count is only a parameter of the query
export async function POST(req: Request) {
  const user = await currentUser();
  const { farmId, boxes } = await req.json();
  if (!Number.isInteger(boxes) || boxes < 1) return Response.json({ error: "How many?" }, { status: 400 });
  await pool.query("UPDATE farms SET boxes_left = boxes_left - $1 WHERE id = $2 AND boxes_left >= $1", [
    boxes,
    farmId,
  ]);
  return Response.json({ ok: true, user: user.id });
}

export async function PUT(req: Request) {
  const { farmId, jars } = await req.json();
  if (!(jars >= 1 && jars <= 12)) return Response.json({ error: "1 to 12 jars" }, { status: 400 });
  const { rows } = await pool.query("SELECT jar_price FROM farms WHERE id = $1", [farmId]);
  const due = rows[0].jar_price * jars;
  await pool.query("UPDATE wallets SET cents = cents - $1 WHERE id = $2", [due, farmId]);
  return Response.json({ due });
}
