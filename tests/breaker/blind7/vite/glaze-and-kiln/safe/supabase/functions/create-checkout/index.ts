import Stripe from 'npm:stripe@17.7.0';
import { createClient } from 'npm:@supabase/supabase-js@2.57.4';

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Client-Info, Apikey',
};

const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY')!);
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') return new Response(null, { status: 200, headers: corsHeaders });

  const token = (req.headers.get('Authorization') ?? '').replace('Bearer ', '');
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return Response.json({ error: 'Please sign in' }, { status: 401, headers: corsHeaders });

  const { items } = await req.json();
  if (!Array.isArray(items) || items.some((i) => !Number.isInteger(i.quantity) || i.quantity < 1 || i.quantity > 20)) {
    return Response.json({ error: 'Invalid cart' }, { status: 400, headers: corsHeaders });
  }

  const { data: products } = await admin
    .from('products')
    .select('id, name, price')
    .eq('in_stock', true)
    .in('id', items.map((i) => i.id));

  const lineItems = [];
  for (const item of items) {
    const product = products?.find((p) => p.id === item.id);
    if (!product) return Response.json({ error: 'Item not available' }, { status: 400, headers: corsHeaders });
    lineItems.push({
      quantity: item.quantity,
      price_data: {
        currency: 'usd',
        product_data: { name: product.name },
        unit_amount: Math.round(Number(product.price) * 100),
      },
    });
  }

  const { data: order, error } = await admin
    .from('orders')
    .insert({ user_id: user.id, items: items.map((i) => ({ id: i.id, quantity: i.quantity })) })
    .select('id')
    .single();
  if (error) return Response.json({ error: 'Could not create order' }, { status: 500, headers: corsHeaders });

  const site = Deno.env.get('SITE_URL')!;
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: lineItems,
    metadata: { order_id: order.id },
    success_url: `${site}/orders`,
    cancel_url: site,
  });

  return Response.json({ url: session.url }, { headers: corsHeaders });
});
