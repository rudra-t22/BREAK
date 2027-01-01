import { auth } from '@clerk/nextjs/server';
import { prisma } from './prisma';

export async function requireWriter() {
  const { userId } = auth();
  if (!userId) throw new Error('Not signed in');
  return prisma.writer.upsert({ where: { id: userId }, update: {}, create: { id: userId } });
}
