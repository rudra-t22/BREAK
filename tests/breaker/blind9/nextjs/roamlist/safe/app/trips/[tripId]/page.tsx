import { and, eq } from 'drizzle-orm';
import { notFound } from 'next/navigation';
import { db } from '@/lib/db';
import { trips } from '@/drizzle/schema';
import { travellerEmail } from '@/lib/traveller';
import { removeTrip } from './actions';

export default async function TripPage({ params }: { params: { tripId: string } }) {
  const email = await travellerEmail();
  if (!email) notFound();

  const [trip] = await db
    .select()
    .from(trips)
    .where(and(eq(trips.id, Number(params.tripId)), eq(trips.plannerEmail, email)));
  if (!trip) notFound();

  return (
    <main>
      <h1>{trip.city}</h1>
      <p style={{ whiteSpace: 'pre-line' }}>{trip.plan}</p>
      <form action={removeTrip.bind(null, trip.id)}>
        <button>Delete trip</button>
      </form>
    </main>
  );
}
