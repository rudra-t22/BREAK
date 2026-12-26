import { prisma } from "@/lib/prisma";

export default async function SubscribersPage() {
  const subscribers = await prisma.subscriber.findMany({ orderBy: { createdAt: "desc" } });

  return (
    <ul>
      {subscribers.map((subscriber) => (
        <li key={subscriber.id}>{subscriber.email}</li>
      ))}
    </ul>
  );
}
