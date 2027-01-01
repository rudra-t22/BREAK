'use server';

import { eq, sql } from 'drizzle-orm';
import { revalidatePath } from 'next/cache';
import { db } from '@/lib/db';
import { spots, spotVotes } from '@/drizzle/schema';
import { travellerEmail } from '@/lib/traveller';

export async function upvote(form: FormData) {
  const email = await travellerEmail();
  if (!email) return;
  const spotId = Number(form.get('spotId'));

  const added = await db
    .insert(spotVotes)
    .values({ spotId, voterEmail: email })
    .onConflictDoNothing()
    .returning({ id: spotVotes.id });
  if (added.length === 0) return;
  await db
    .update(spots)
    .set({ score: sql`${spots.score} + 1` })
    .where(eq(spots.id, spotId));
  revalidatePath('/spots');
}
