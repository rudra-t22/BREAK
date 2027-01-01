import { NextResponse } from 'next/server';
import { supabaseForRequest } from '@/utils/supabase/server';
import { serviceDb } from '@/utils/supabase/service';
import { currentMember } from '@/utils/member';

export async function POST(request: Request) {
  const user = await currentMember();
  if (!user) return NextResponse.json({ error: 'sign in' }, { status: 401 });

  const { plotId, season } = await request.json();
  if (!['spring', 'summer', 'autumn'].includes(season)) {
    return NextResponse.json({ error: 'bad season' }, { status: 400 });
  }

  const { data: plot } = await supabaseForRequest()
    .from('garden_plots')
    .select('id')
    .eq('id', plotId)
    .single();
  if (!plot) return NextResponse.json({ error: 'no such plot' }, { status: 404 });

  const { data, error } = await serviceDb()
    .from('plot_bookings')
    .insert({ plot_id: plot.id, member_id: user.id, season })
    .select('id')
    .single();
  if (error) return NextResponse.json({ error: 'plot is taken' }, { status: 409 });
  return NextResponse.json(data, { status: 201 });
}
