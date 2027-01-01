import { NextResponse } from 'next/server';
import { serviceDb } from '@/utils/supabase/service';
import { currentMember } from '@/utils/member';

export async function PATCH(request: Request) {
  const user = await currentMember();
  if (!user) return NextResponse.json({ error: 'sign in' }, { status: 401 });

  const changes = await request.json();
  const { error } = await serviceDb().from('members').update(changes).eq('id', user.id);
  if (error) return NextResponse.json({ error: 'failed' }, { status: 400 });
  return NextResponse.json({ ok: true });
}
