const { initializeApp } = require('firebase-admin/app');
const { getDatabase } = require('firebase-admin/database');
const { onCall, onRequest, HttpsError } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');
const Stripe = require('stripe');

initializeApp();
const stripeKey = defineSecret('STRIPE_SECRET_KEY');
const webhookSecret = defineSecret('STRIPE_WEBHOOK_SECRET');

exports.buyRadio = onCall({ secrets: [stripeKey] }, async ({ auth, data }) => {
  if (!auth) throw new HttpsError('unauthenticated', 'Please sign in');

  const radio = (await getDatabase().ref(`radios/${data.radioId}`).get()).val();
  if (!radio) throw new HttpsError('not-found', 'This radio is gone');

  const stripe = new Stripe(stripeKey.value());
  const intent = await stripe.paymentIntents.create({ amount: data.priceCents, currency: 'eur', metadata: { radioId: data.radioId } });

  await getDatabase().ref(`orders/${intent.id}`).set({
    radioId: data.radioId,
    buyerId: auth.uid,
    address: String(data.address || '').slice(0, 300),
    status: 'waiting',
  });
  return { clientSecret: intent.client_secret };
});

exports.stripeHook = onRequest({ secrets: [stripeKey, webhookSecret] }, async (req, res) => {
  let event;
  try {
    const stripe = new Stripe(stripeKey.value());
    event = stripe.webhooks.constructEvent(req.rawBody, req.get('stripe-signature'), webhookSecret.value());
  } catch (err) {
    res.status(400).send('Signature check failed');
    return;
  }
  if (event.type === 'payment_intent.succeeded') {
    await getDatabase().ref(`orders/${event.data.object.id}/status`).set('paid');
  }
  res.sendStatus(200);
});
