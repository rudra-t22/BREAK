import { one, pool } from "@/lib/db";
import { currentDriver } from "@/lib/session";

export async function POST(req: Request) {
  const driver = await currentDriver();
  if (!driver) return Response.json({ error: "Log in first" }, { status: 401 });

  const { drivewayId, plate, hours, startsAt } = await req.json();
  if (!Number.isInteger(hours) || hours < 1 || hours > 72) {
    return Response.json({ error: "Between 1 and 72 hours" }, { status: 400 });
  }

  const spot = await one("SELECT id, hourly_cents FROM driveways WHERE id = $1", [drivewayId]);
  if (!spot) return Response.json({ error: "No such driveway" }, { status: 404 });
  const cost = spot.hourly_cents * hours;

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const paid = await client.query("UPDATE drivers SET wallet_cents = wallet_cents - $1 WHERE id = $2 AND wallet_cents >= $1", [cost, driver.id]);
    if (paid.rowCount === 0) {
      await client.query("ROLLBACK");
      return Response.json({ error: "Top up your wallet" }, { status: 402 });
    }
    const stay = await client.query(
      "INSERT INTO stays (driveway_id, driver_id, plate, hours, starts_at) VALUES ($1, $2, $3, $4, $5) RETURNING id",
      [spot.id, driver.id, String(plate).slice(0, 12), hours, new Date(startsAt)],
    );
    await client.query("COMMIT");
    return Response.json({ id: stay.rows[0].id }, { status: 201 });
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}
