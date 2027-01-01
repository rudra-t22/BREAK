import { NextResponse } from 'next/server';
import { serviceDb } from '@/utils/supabase/service';
import { currentMember } from '@/utils/member';

export async function DELETE(_request: Request, { params }: { params: { bookingId: string } }) {
  const user = await currentMember();
  if (!user) return NextResponse.json({ error: 'sign in' }, { status: 401 });

  const { error } = await serviceDb()
    .from('plot_bookings')
    .delete()
    .eq('id', params.bookingId)
    .eq('member_id', user.id);
  if (error) return NextResponse.json({ error: 'failed' }, { status: 500 });
  return NextResponse.json({ ok: true });
}
