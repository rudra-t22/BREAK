import { desc, eq } from 'drizzle-orm';
import Link from 'next/link';
import { db } from '@/lib/db';
import { trips } from '@/drizzle/schema';
import { travellerEmail } from '@/lib/traveller';
import PlanForm from './PlanForm';

export default async function Home() {
  const email = await travellerEmail();
  if (!email) return <a href="/api/auth/signin">Sign in to plan a trip</a>;

  const mine = await db.select().from(trips).where(eq(trips.plannerEmail, email)).orderBy(desc(trips.createdAt));

  return (
    <main>
      <PlanForm />
      <ul>
        {mine.map((trip) => (
          <li key={trip.id}>
            <Link href={`/trips/${trip.id}`}>{trip.city}</Link>
          </li>
        ))}
      </ul>
      <Link href="/spots">Popular spots</Link>
    </main>
  );
}
