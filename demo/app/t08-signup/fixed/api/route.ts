import { db } from "../../../../lib/t08/db";

export async function POST(request: Request) {
  const body = await request.json();
  if (!body.name || !body.email) {
    return Response.json({ error: "Name and email are required" }, { status: 400 });
  }
  // Fixed by hand: only these two fields are copied, and the server chooses the role.
  const user = await db.user.create({
    data: { name: String(body.name), email: String(body.email), role: "user" },
  });
  return Response.json(user, { status: 201 });
}
