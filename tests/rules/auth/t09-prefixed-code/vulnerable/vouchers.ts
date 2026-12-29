export async function issue(db: Db, guestId: string) {
  const accessCode = "CLUB-" + Date.now().toString(36).toUpperCase();
  const inviteCode = `JOIN-${Date.now().toString().slice(-6)}`;
  const saved = await db.run("insert into vouchers (guest) values (?)", [guestId]);
  const code = `GIFT-${String(saved.insertId).padStart(8, "0")}`;
  return { accessCode, inviteCode, code };
}

export function voucherOf(row: { lastInsertRowid: number }) {
  return { code: "SPA" + row.lastInsertRowid };
}
