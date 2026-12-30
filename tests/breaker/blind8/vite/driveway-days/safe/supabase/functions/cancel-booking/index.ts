import { admin, cors, currentUser, reply } from '../_shared/http.ts';

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: cors });

  const user = await currentUser(req);
  if (!user) return reply({ error: 'Not signed in' }, 401);

  const { bookingId } = await req.json();
  const { error } = await admin
    .from('bookings')
    .update({ status: 'cancelled' })
    .eq('id', bookingId)
    .eq('driver_id', user.id);

  return error ? reply({ error: 'Could not cancel' }, 500) : reply({ ok: true });
});
