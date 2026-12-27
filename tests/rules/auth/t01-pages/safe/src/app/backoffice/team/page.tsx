import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth";

export default async function TeamPage() {
  const session = await getServerSession(authOptions);
  const isAdmin = session?.user?.email === process.env.ADMIN_EMAIL;
  return isAdmin ? <h1>Team</h1> : <h1>No access</h1>;
}
