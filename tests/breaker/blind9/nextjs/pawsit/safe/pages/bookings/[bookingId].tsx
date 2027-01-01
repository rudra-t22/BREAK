import { useEffect, useState } from 'react';
import { useRouter } from 'next/router';

type Booking = { petName: string; visits: number; totalCents: number; keyInstructions: string; status: string };

export default function BookingPage() {
  const router = useRouter();
  const id = router.query.bookingId;
  const [booking, setBooking] = useState<Booking | null>(null);

  useEffect(() => {
    if (!id) return;
    fetch(`/api/bookings/${id}`).then(async (r) => r.ok && setBooking(await r.json()));
  }, [id]);

  async function cancel() {
    await fetch(`/api/bookings/${id}`, { method: 'DELETE' });
    router.push('/book');
  }

  if (!booking) return <p>Loading</p>;
  return (
    <main>
      <h1>{booking.petName}</h1>
      <p>
        {booking.visits} visits, ${(booking.totalCents / 100).toFixed(2)}, {booking.status}
      </p>
      <p>{booking.keyInstructions}</p>
      <button onClick={cancel}>Cancel</button>
    </main>
  );
}
