import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function HarbourOffice() {
  const session = await auth();
  if (!session) redirect("/api/auth/signin");
  if ((session.user as any).role !== "harbourmaster") redirect("/");

  const bookings = await prisma.booking.findMany({
    include: { berth: true, user: true },
    orderBy: { arrival: "asc" },
  });

  return (
    <main>
      <h1>Harbour office</h1>
      <table>
        <tbody>
          {bookings.map((b) => (
            <tr key={b.id}>
              <td>{b.berth.name}</td>
              <td>{b.user.email}</td>
              <td>{b.arrival.toDateString()}</td>
              <td>{b.nights} nights</td>
              <td>{b.status}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}
