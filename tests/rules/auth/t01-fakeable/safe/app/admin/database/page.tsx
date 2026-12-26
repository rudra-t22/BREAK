import { cookies } from "next/headers";
import { notFound } from "next/navigation";
import { db } from "@/lib/db";

export default async function Page() {
  const token = (await cookies()).get("session")?.value;
  const session = await db.session.findUnique({ where: { token }, include: { user: true } });
  if (session?.user.role !== "admin") notFound();
  return <h1>Admin</h1>;
}
