import { hash } from "@node-rs/argon2";
import { db, first } from "~/lib/db";
import { logIn } from "~/lib/auth";

export async function POST(request) {
  const { email, password, nickname, invite } = await request.json();
  if (!email || !nickname || (password || "").length < 10) {
    return Response.json({ error: "Fill in everything, password of 10+ characters" }, { status: 400 });
  }
  const pass = await hash(password);

  const claimed = await db.execute({ sql: "UPDATE invites SET used = 1 WHERE code = ? AND used = 0", args: [String(invite)] });
  if (claimed.rowsAffected !== 1) return Response.json({ error: "Invite not valid" }, { status: 403 });

  const member = await first("INSERT INTO members (email, pass, nickname) VALUES (?, ?, ?) RETURNING id", [email, pass, nickname]);
  await logIn(member.id);
  return Response.json({ ok: true });
}
