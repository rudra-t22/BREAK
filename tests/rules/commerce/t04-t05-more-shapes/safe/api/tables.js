import { sql } from "../lib/db";

// A tagged template is safe from SQL injection, but not from -5
export async function POST(request) {
  const body = await request.json();
  if (!(body.party > 0)) return Response.json({ error: "For how many?" }, { status: 400 });
  await sql`update sittings set places = places - ${body.party} where id = ${body.sittingId}`;
  return Response.json({ ok: true });
}

export async function PUT(request) {
  const { sittingId, ...rest } = await request.json();
  const guests = Math.max(1, Math.floor(rest.guests));
  await sql`insert into bookings (sitting_id, guests) values (${sittingId}, ${guests})`;
  return Response.json({ ok: true });
}
