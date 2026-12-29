import { NextResponse } from 'next/server';
import { FieldValue } from 'firebase-admin/firestore';
import { adminDb } from '@/lib/firebaseAdmin';
import { getMember } from '@/lib/session';

// Give some of your crumbs (loyalty points) to a friend
export async function POST(req: Request) {
  const member = await getMember();
  if (!member) return NextResponse.json({ error: 'Sign in first' }, { status: 401 });

  const { friendId, crumbs } = await req.json();
  if (typeof friendId !== 'string' || !friendId || friendId === member.uid) {
    return NextResponse.json({ error: 'Bad request' }, { status: 400 });
  }
  if (!Number.isSafeInteger(crumbs) || crumbs <= 0) {
    return NextResponse.json({ error: 'Bad request' }, { status: 400 });
  }

  const mine = adminDb.collection('members').doc(member.uid);
  const theirs = adminDb.collection('members').doc(friendId);

  const ok = await adminDb.runTransaction(async (tx) => {
    const [me, friend] = await Promise.all([tx.get(mine), tx.get(theirs)]);
    if (!friend.exists || (me.data()?.crumbs ?? 0) < crumbs) return false;
    tx.update(mine, { crumbs: FieldValue.increment(-crumbs) });
    tx.update(theirs, { crumbs: FieldValue.increment(crumbs) });
    return true;
  });

  return NextResponse.json({ ok }, { status: ok ? 200 : 409 });
}
