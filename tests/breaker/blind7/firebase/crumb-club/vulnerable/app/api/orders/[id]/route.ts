import { NextResponse } from 'next/server';
import { adminDb } from '@/lib/firebaseAdmin';
import { getMember } from '@/lib/session';

type Ctx = { params: Promise<{ id: string }> };

export async function DELETE(_req: Request, { params }: Ctx) {
  const member = await getMember();
  if (!member) return NextResponse.json({ error: 'Sign in first' }, { status: 401 });

  const { id } = await params;
  await adminDb.collection('orders').doc(id).delete();
  return NextResponse.json({ removed: id });
}
