import { NextResponse } from 'next/server';
import { serviceDb } from '@/utils/supabase/service';
import { currentMember } from '@/utils/member';

export async function PATCH(request: Request) {
  const user = await currentMember();
  if (!user) return NextResponse.json({ error: 'sign in' }, { status: 401 });

  const body = await request.json();
  const changes = {
    display_name: String(body.display_name ?? '').slice(0, 80),
    phone: String(body.phone ?? '').slice(0, 30),
  };
  const { error } = await serviceDb().from('members').update(changes).eq('id', user.id);
  if (error) return NextResponse.json({ error: 'failed' }, { status: 400 });
  return NextResponse.json({ ok: true });
}
