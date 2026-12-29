import bcrypt from "bcryptjs";
import { one } from "@/lib/db";
import { startSession } from "@/lib/session";

export async function POST(req: Request) {
  const { email, password } = await req.json();
  const driver = await one("SELECT id, password_hash FROM drivers WHERE email = $1", [String(email).toLowerCase()]);
  if (!driver || !(await bcrypt.compare(String(password), driver.password_hash))) {
    return Response.json({ error: "Wrong email or password" }, { status: 401 });
  }
  await startSession(driver.id);
  return Response.json({ ok: true });
}
