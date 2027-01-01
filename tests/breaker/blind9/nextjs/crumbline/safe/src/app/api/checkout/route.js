import { adminDatabase } from '@/services/database';
import { payments } from '@/services/payments';

export async function POST(request) {
  const { basket, email, giftCode } = await request.json();
  const valid =
    Array.isArray(basket) &&
    basket.length > 0 &&
    basket.length <= 20 &&
    basket.every((row) => Number.isInteger(row.count) && row.count >= 1 && row.count <= 24);
  if (!valid) return Response.json({ error: 'bad basket' }, { status: 400 });

  const db = adminDatabase();
  const { data: breads } = await db
    .from('breads')
    .select('id, name, price_cents')
    .eq('on_menu', true)
    .in(
      'id',
      basket.map((row) => row.id),
    );
  const catalogue = new Map((breads ?? []).map((bread) => [bread.id, bread]));
  if (!basket.every((row) => catalogue.has(row.id))) {
    return Response.json({ error: 'bad basket' }, { status: 400 });
  }
  const lines = basket.map((row) => ({ id: row.id, name: catalogue.get(row.id).name, count: row.count }));
  const { data: order } = await db.from('orders').insert({ email, lines }).select('id').single();

  const options = {
    mode: 'payment',
    customer_email: email,
    client_reference_id: order.id,
    line_items: basket.map((row) => ({
      quantity: row.count,
      price_data: {
        currency: 'usd',
        unit_amount: catalogue.get(row.id).price_cents,
        product_data: { name: catalogue.get(row.id).name },
      },
    })),
    success_url: `${process.env.SITE_URL}/thanks`,
    cancel_url: process.env.SITE_URL,
  };

  if (giftCode) {
    const { data: card } = await db
      .from('gift_cards')
      .update({ redeemed_at: new Date().toISOString() })
      .eq('code', String(giftCode))
      .is('redeemed_at', null)
      .select('amount_cents')
      .maybeSingle();
    if (card) {
      await db.from('orders').update({ gift_code: String(giftCode) }).eq('id', order.id);
      const discount = await payments.coupons.create({ amount_off: card.amount_cents, currency: 'usd', duration: 'once' });
      options.discounts = [{ coupon: discount.id }];
    }
  }

  const session = await payments.checkout.sessions.create(options);
  return Response.json({ url: session.url });
}
