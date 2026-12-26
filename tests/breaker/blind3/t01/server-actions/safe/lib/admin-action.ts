import { auth } from "@/auth";

export function adminAction<Args extends unknown[], Result>(run: (...args: Args) => Promise<Result>) {
  return async (...args: Args) => {
    const session = await auth();
    if (session?.user.role !== "ADMIN") throw new Error("Forbidden");
    return run(...args);
  };
}

export async function requireOwnerEmail() {
  const session = await auth();
  const owners = (process.env.OWNER_EMAILS ?? "").split(",");
  if (!session?.user.email || !owners.includes(session.user.email)) {
    throw new Error("Forbidden");
  }
}
