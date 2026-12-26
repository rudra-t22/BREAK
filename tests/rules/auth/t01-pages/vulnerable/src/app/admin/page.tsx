import { prisma } from "@/lib/prisma";
import { UsersTable } from "@/components/users-table";

export const dynamic = "force-dynamic";

export default async function AdminPage() {
  const users = await prisma.user.findMany({ include: { orders: true } });
  return (
    <main>
      <h1>Admin dashboard</h1>
      <UsersTable users={users} />
      {users.map((user) => <p key={user.id}>{user.role === "admin" ? "Admin" : "User"}</p>)}
    </main>
  );
}
