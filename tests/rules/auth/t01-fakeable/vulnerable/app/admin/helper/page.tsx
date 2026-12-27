import { notFound } from "next/navigation";
import { getUser, isAdmin } from "@/lib/auth";

export default async function Page() {
  const user = await getUser();
  if (!isAdmin(user)) notFound();
  return <h1>Admin</h1>;
}
