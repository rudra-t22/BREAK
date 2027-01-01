'use server';

import { and, eq } from 'drizzle-orm';
import { redirect } from 'next/navigation';
import { db } from '@/lib/db';
import { trips } from '@/drizzle/schema';
import { travellerEmail } from '@/lib/traveller';

export async function removeTrip(tripId: number) {
  const email = await travellerEmail();
  if (!email) return;
  await db.delete(trips).where(and(eq(trips.id, tripId), eq(trips.plannerEmail, email)));
  redirect('/');
}
