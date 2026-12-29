import { viewer } from "@/lib/auth";
import { sql } from "@/lib/db";

type Context = { params: Promise<{ id: string }> };

export async function PUT(req: Request, { params }: Context) {
  const user = await viewer();
  if (!user) return Response.json({ error: "Log in first" }, { status: 401 });

  const { id } = await params;
  const { title, synopsis } = await req.json();
  if (typeof title !== "string" || !title.trim()) return Response.json({ error: "Title?" }, { status: 400 });

  const rows = await sql`
    update films set title = ${title}, synopsis = ${String(synopsis ?? "")}
    where id = ${id} and maker_id = ${user.id}
    returning id, title`;
  if (!rows.length) return Response.json({ error: "Not found" }, { status: 404 });
  return Response.json(rows[0]);
}
