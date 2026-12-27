import { prisma } from "@/lib/prisma";

type Props = { searchParams: Promise<{ booking?: string }> };

export default async function ConfirmationPage({ searchParams }: Props) {
  const { booking: bookingId } = await searchParams;
  const booking = await prisma.booking.findUniqueOrThrow({
    where: { id: bookingId },
  });

  return (
    <main>
      <h1>See you soon, {booking.guestName}</h1>
      <p>
        We sent the details to {booking.guestEmail} and {booking.guestPhone}.
      </p>
    </main>
  );
}
