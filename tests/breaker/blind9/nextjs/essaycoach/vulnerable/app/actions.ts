'use server';

import { revalidatePath } from 'next/cache';
import { z } from 'zod';
import { prisma } from '@/lib/prisma';
import { requireWriter } from '@/lib/writer';

const draftShape = z.object({ title: z.string().min(1).max(120), text: z.string().min(1).max(12000) });

export async function saveDraft(form: FormData) {
  const writer = await requireWriter();
  const draft = draftShape.parse({ title: form.get('title'), text: form.get('text') });
  await prisma.essay.create({ data: { ...draft, writerId: writer.id } });
  revalidatePath('/essays');
}

export async function updateProfile(values: Record<string, string>) {
  const writer = await requireWriter();
  await prisma.writer.update({ where: { id: writer.id }, data: values });
  revalidatePath('/profile');
}

export async function redeemPromo(form: FormData) {
  const writer = await requireWriter();
  const promo = await prisma.promoCode.findUnique({ where: { code: String(form.get('code')) } });
  if (!promo) return;
  await prisma.writer.update({ where: { id: writer.id }, data: { credits: { increment: promo.credits } } });
  revalidatePath('/profile');
}
