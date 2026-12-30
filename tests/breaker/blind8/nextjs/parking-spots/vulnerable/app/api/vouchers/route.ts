import { one, pool } from "@/lib/db";
import { currentDriver } from "@/lib/session";

export async function POST(req: Request) {
  const driver = await currentDriver();
  if (!driver) return Response.json({ error: "Log in first" }, { status: 401 });

  const { code } = await req.json();
  const voucher = await one("SELECT * FROM vouchers WHERE code = $1", [String(code).trim()]);
  if (!voucher) return Response.json({ error: "Unknown voucher" }, { status: 404 });
  if (voucher.used_by) return Response.json({ error: "Already used" }, { status: 409 });

  await pool.query("UPDATE vouchers SET used_by = $1 WHERE code = $2", [driver.id, voucher.code]);
  await pool.query("UPDATE drivers SET wallet_cents = wallet_cents + $1 WHERE id = $2", [voucher.value_cents, driver.id]);
  return Response.json({ added: voucher.value_cents });
}
