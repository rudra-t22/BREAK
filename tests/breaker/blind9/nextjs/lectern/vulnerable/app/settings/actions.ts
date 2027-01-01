'use server';

import { revalidatePath } from 'next/cache';
import { prisma } from '@/data/prisma';
import { learnerId } from '@/data/learner';

export async function saveSettings(form: FormData) {
  const id = await learnerId();
  const fields = Object.fromEntries([...form.entries()].filter(([key]) => !key.startsWith('$')));
  await prisma.user.update({ where: { id }, data: fields });
  revalidatePath('/settings');
}
