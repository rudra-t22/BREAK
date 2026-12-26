import { redirect } from "next/navigation";
import { auth } from "@/auth";

export const gate = async () => {
  const session = await auth();
  const allowed = session?.user?.role === "ADMIN";
  if (!allowed) {
    redirect("/");
  }
  return session;
};
