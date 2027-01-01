import { NextResponse } from 'next/server';
import { randomUUID } from 'crypto';
import { supabaseForRequest } from '@/utils/supabase/server';
import { serviceDb } from '@/utils/supabase/service';
import { currentMember } from '@/utils/member';

const ALLOWED: Record<string, string> = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp' };
const MAX_BYTES = 4 * 1024 * 1024;

export async function POST(request: Request, { params }: { params: { bookingId: string } }) {
  const user = await currentMember();
  if (!user) return NextResponse.json({ error: 'sign in' }, { status: 401 });

  const { data: booking } = await supabaseForRequest()
    .from('plot_bookings')
    .select('id')
    .eq('id', params.bookingId)
    .eq('member_id', user.id)
    .single();
  if (!booking) return NextResponse.json({ error: 'not found' }, { status: 404 });

  const form = await request.formData();
  const photo = form.get('photo');
  if (!(photo instanceof File) || !ALLOWED[photo.type] || photo.size > MAX_BYTES) {
    return NextResponse.json({ error: 'send a jpg, png or webp up to 4 MB' }, { status: 400 });
  }
  const objectName = `${booking.id}/${randomUUID()}${ALLOWED[photo.type]}`;
  const storage = serviceDb().storage.from('plot-photos');
  const { error } = await storage.upload(objectName, photo, { contentType: photo.type });
  if (error) return NextResponse.json({ error: 'upload failed' }, { status: 500 });

  await serviceDb().from('plot_bookings').update({ photo_path: objectName }).eq('id', booking.id);
  return NextResponse.redirect(new URL('/my', request.url), 303);
}
