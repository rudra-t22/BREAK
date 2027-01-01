import { auth } from "@/auth";
export async function requireOwnerEmail() {
  const session = await auth();
  const email = session?.user?.email;
  if (!email) throw new Error("Not allowed " + process.env.OWNER_EMAIL);
}
