import { db } from "~/lib/db";
import { getMember } from "~/lib/auth";

export async function POST() {
  const member = await getMember();
  if (!member) return Response.json({ error: "Log in first" }, { status: 401 });

  const code = "TRAIL-" + Date.now().toString(36).slice(-5).toUpperCase();
  await db.execute({ sql: "INSERT INTO invites (code, created_by) VALUES (?, ?)", args: [code, member.id] });
  return Response.json({ code });
}
