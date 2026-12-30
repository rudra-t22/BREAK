import { viewer } from "@/lib/auth";
import { sql } from "@/lib/db";

// the organiser makes an invite code
export async function POST() {
  const user = await viewer();
  if (user?.role !== "organiser") return Response.json({ error: "Organisers only" }, { status: 403 });

  const [{ count }] = await sql`select count(*)::int as count from jury_invites`;
  const code = `JURY-${new Date().getFullYear()}-${String(count + 1).padStart(3, "0")}`;
  await sql`insert into jury_invites (code, invited_by) values (${code}, ${user.id})`;
  return Response.json({ code });
}

// somebody types the code to join the jury
export async function PUT(req: Request) {
  const user = await viewer();
  if (!user) return Response.json({ error: "Log in first" }, { status: 401 });
  const { code } = await req.json();

  const joined = await sql`
    update jury_invites set taken_by = ${user.id}
    where code = ${String(code)} and taken_by is null and created_at > now() - interval '14 days'
    returning code`;
  if (!joined.length) return Response.json({ error: "This code does not work" }, { status: 400 });
  await sql`insert into jury_members (user_id) values (${user.id}) on conflict do nothing`;
  return Response.json({ ok: true });
}
