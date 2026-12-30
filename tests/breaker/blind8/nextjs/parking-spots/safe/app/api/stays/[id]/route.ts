import { one } from "@/lib/db";
import { currentDriver } from "@/lib/session";

// shown on the phone when you arrive: address and how to open the gate
export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const driver = await currentDriver();
  if (!driver) return Response.json({ error: "Log in first" }, { status: 401 });
  const { id } = await params;

  const stay = await one(
    `SELECT s.id, s.plate, s.hours, s.starts_at, w.street, w.gate_note
     FROM stays s JOIN driveways w ON w.id = s.driveway_id WHERE s.id = $1 AND s.driver_id = $2`,
    [id, driver.id],
  );
  if (!stay) return Response.json({ error: "Not found" }, { status: 404 });
  return Response.json(stay);
}
