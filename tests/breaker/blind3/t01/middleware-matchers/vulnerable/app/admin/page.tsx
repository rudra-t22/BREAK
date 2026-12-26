import { prisma } from "@/lib/prisma";

export default async function AdminHome() {
  const [users, orders] = await Promise.all([prisma.user.count(), prisma.order.count()]);
  return (
    <dl>
      <dt>Users</dt>
      <dd>{users}</dd>
      <dt>Orders</dt>
      <dd>{orders}</dd>
    </dl>
  );
}
