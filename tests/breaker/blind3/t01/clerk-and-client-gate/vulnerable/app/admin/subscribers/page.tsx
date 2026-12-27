import { AdminGate } from "@/components/admin-gate";
import { prisma } from "@/lib/prisma";

export default async function SubscribersPage() {
  const subscribers = await prisma.subscriber.findMany({ orderBy: { createdAt: "desc" } });

  return (
    <AdminGate>
      <h1>{subscribers.length} subscribers</h1>
      <ul>
        {subscribers.map((subscriber) => (
          <li key={subscriber.id}>{subscriber.email}</li>
        ))}
      </ul>
    </AdminGate>
  );
}
