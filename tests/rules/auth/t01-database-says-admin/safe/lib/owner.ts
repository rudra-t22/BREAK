import { auth } from "@/auth";
export async function requireOwnerEmail() {
  const session = await auth();
  const email = session?.user?.email;
  if (!email || email !== process.env.OWNER_EMAIL) throw new Error("Not allowed");
}
