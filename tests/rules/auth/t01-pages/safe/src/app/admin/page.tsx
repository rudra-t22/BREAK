import { prisma } from "@/lib/prisma";

export default async function AdminPage() {
  return <p>{await prisma.user.count()} users</p>;
}
