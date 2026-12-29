import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function MyBookings() {
  const session = await auth();
  if (!session?.user?.id) redirect("/api/auth/signin");
  const mine = await prisma.booking.findMany({
    where: { userId: session.user.id },
    include: { berth: true },
  });
  return (
    <ul>
      {mine.map((b) => (
        <li key={b.id}>
          {b.berth.name}, {b.nights} nights from {b.arrival.toDateString()} ({b.status})
        </li>
      ))}
    </ul>
  );
}
