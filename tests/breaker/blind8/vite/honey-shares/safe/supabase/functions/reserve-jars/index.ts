import { createClient } from 'npm:@supabase/supabase-js@2';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Client-Info, Apikey',
};

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response(null, { status: 200, headers: corsHeaders });

  const supabase = createClient(
    Deno.env.get('SUPABASE_URL')!,
    Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!,
  );

  const token = (req.headers.get('Authorization') ?? '').replace('Bearer ', '');
  const { data: { user } } = await supabase.auth.getUser(token);
  if (!user) return json({ error: 'Please sign in first' }, 401);

  const { batchId, jars } = await req.json();
  if (!Number.isInteger(jars) || jars < 1 || jars > 24) {
    return json({ error: 'You can reserve 1 to 24 jars' }, 400);
  }

  const { data: batch } = await supabase
    .from('honey_batches')
    .select('id, price_cents')
    .eq('id', batchId)
    .maybeSingle();
  if (!batch) return json({ error: 'Batch not found' }, 404);

  const total = batch.price_cents * jars;

  const { data, error } = await supabase.from('reservations').insert({ batch_id: batch.id, member_id: user.id, jars, total_cents: total }).select().single();

  if (error) return json({ error: 'Could not save the reservation' }, 500);
  return json({ reservation: data });
});
