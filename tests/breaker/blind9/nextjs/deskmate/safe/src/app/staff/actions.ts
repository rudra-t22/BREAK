'use server';

import { eq } from 'drizzle-orm';
import { revalidatePath } from 'next/cache';
import { db } from '~/db/client';
import { tickets } from '~/db/schema';
import { getViewer } from '~/lib/viewer';

export async function closeTicket(data: FormData) {
  const viewer = await getViewer();
  if (viewer?.level !== 'support') return;
  await db.update(tickets).set({ state: 'closed' }).where(eq(tickets.id, Number(data.get('id'))));
  revalidatePath('/staff');
}
