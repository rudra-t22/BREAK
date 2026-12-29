import { randomBytes } from "node:crypto";
import { db } from "~/lib/db";
import { getMember } from "~/lib/auth";

export async function POST() {
  const member = await getMember();
  if (!member) return Response.json({ error: "Log in first" }, { status: 401 });

  const code = "TRAIL-" + randomBytes(16).toString("hex").toUpperCase();
  await db.execute({ sql: "INSERT INTO invites (code, created_by) VALUES (?, ?)", args: [code, member.id] });
  return Response.json({ code });
}
