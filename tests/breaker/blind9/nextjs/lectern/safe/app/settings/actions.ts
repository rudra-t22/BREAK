'use server';

import { revalidatePath } from 'next/cache';
import { prisma } from '@/data/prisma';
import { learnerId } from '@/data/learner';

export async function saveSettings(form: FormData) {
  const id = await learnerId();
  const name = String(form.get('name') ?? '').slice(0, 80);
  const bio = String(form.get('bio') ?? '').slice(0, 600);
  await prisma.user.update({ where: { id }, data: { name, bio } });
  revalidatePath('/settings');
}
