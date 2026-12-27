import { getServerSession } from "next-auth";
import { authOptions } from "@/lib/auth-options";

export async function currentUser(req: any, res: any) {
  const session = await getServerSession(req, res, authOptions);
  return session?.user ?? null;
}
