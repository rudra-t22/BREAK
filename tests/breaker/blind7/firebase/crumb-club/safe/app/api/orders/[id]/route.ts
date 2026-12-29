import { NextResponse } from 'next/server';
import { adminDb } from '@/lib/firebaseAdmin';
import { getMember } from '@/lib/session';

type Ctx = { params: Promise<{ id: string }> };

export async function DELETE(_req: Request, { params }: Ctx) {
  const member = await getMember();
  if (!member) return NextResponse.json({ error: 'Sign in first' }, { status: 401 });

  const { id } = await params;
  const ref = adminDb.collection('orders').doc(id);
  const order = await ref.get();
  if (!order.exists || order.get('memberId') !== member.uid) {
    return NextResponse.json({ error: 'Order not found' }, { status: 404 });
  }
  await ref.delete();
  return NextResponse.json({ removed: id });
}
