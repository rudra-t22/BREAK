import { PrismaClient } from '@prisma/client';

const store = globalThis as unknown as { client?: PrismaClient };

export const prisma = (store.client ??= new PrismaClient());
