import { db } from "../../../lib/t08/db";

export async function POST(request: Request) {
  const body = await request.json();
  if (!body.name || !body.email) {
    return Response.json({ error: "Name and email are required" }, { status: 400 });
  }
  // The bug: this also saves fields that the form doesn't have, such as "role".
  const user = await db.user.create({ data: { ...body } });
  return Response.json(user, { status: 201 });
}
