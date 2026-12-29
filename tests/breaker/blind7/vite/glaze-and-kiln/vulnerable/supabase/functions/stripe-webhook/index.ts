import { createClient } from 'npm:@supabase/supabase-js@2.57.4';

const supabase = createClient(
  Deno.env.get('SUPABASE_URL')!,
  Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!,
);

Deno.serve(async (req: Request) => {
  const event = await req.json();

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const { error } = await supabase
      .from('orders')
      .update({ status: 'paid' })
      .eq('id', session.metadata.order_id);
    if (error) {
      console.error('order update failed', error.message);
      return new Response('error', { status: 500 });
    }
  }

  return Response.json({ received: true });
});
