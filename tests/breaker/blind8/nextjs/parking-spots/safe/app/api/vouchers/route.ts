import { pool } from "@/lib/db";
import { currentDriver } from "@/lib/session";

export async function POST(req: Request) {
  const driver = await currentDriver();
  if (!driver) return Response.json({ error: "Log in first" }, { status: 401 });

  const { code } = await req.json();
  // claiming and crediting happen in one statement, so a voucher counts once
  const res = await pool.query(
    `WITH claimed AS (
       UPDATE vouchers SET used_by = $1 WHERE code = $2 AND used_by IS NULL RETURNING value_cents
     )
     UPDATE drivers SET wallet_cents = wallet_cents + claimed.value_cents
     FROM claimed WHERE drivers.id = $1 RETURNING claimed.value_cents`,
    [driver.id, String(code).trim()],
  );
  if (res.rowCount === 0) return Response.json({ error: "Unknown or used voucher" }, { status: 409 });
  return Response.json({ added: res.rows[0].value_cents });
}
