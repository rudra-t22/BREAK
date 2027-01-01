import { PrismaClient } from '@prisma/client';

const globalRef = globalThis;

export const db = globalRef.prismaClient || new PrismaClient();

if (process.env.NODE_ENV !== 'production') globalRef.prismaClient = db;
