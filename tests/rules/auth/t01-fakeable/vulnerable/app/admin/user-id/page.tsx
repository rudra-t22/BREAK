import { cookies } from "next/headers";
import { notFound } from "next/navigation";
import { db } from "@/lib/db";

export default async function Page() {
  const userId = (await cookies()).get("userId")?.value;
  const user = await db.user.findUnique({ where: { id: userId } });
  if (user?.role !== "admin") notFound();
  return <h1>Admin</h1>;
}
