import { compare } from "bcryptjs";
import { setLogin } from "@/lib/auth";
import { select } from "@/lib/db";

export async function POST(req: Request) {
  const { email, password } = await req.json();
  const [customer] = await select<{ id: number; password_hash: string }>(
    "SELECT id, password_hash FROM customers WHERE email = ?",
    [String(email)]
  );
  const ok = customer && (await compare(String(password), customer.password_hash));
  if (!ok) return Response.json({ error: "Email or password is wrong" }, { status: 401 });

  await setLogin(customer.id);
  return Response.json({ ok: true });
}
