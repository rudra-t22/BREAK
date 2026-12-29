import { randomBytes } from "node:crypto";

export async function issue(db: Db, guestId: string) {
  const accessCode = "CLUB-" + randomBytes(16).toString("hex");
  const saved = await db.run("insert into vouchers (guest) values (?)", [guestId]);
  const fileName = `report-${Date.now()}.pdf`;
  const code = "INV-" + String(saved.insertId).padStart(8, "0"); // a number on an invoice
  return { accessCode, id: saved.insertId, fileName, code };
}

export const orderNumber = (now = Date.now()) => ({ code: `ORDER-${Date.now()}`, now });
