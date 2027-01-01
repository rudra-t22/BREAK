import { createFileRoute } from '@tanstack/react-router'
import Stripe from 'stripe'
import { adminDb } from '../../lib/adminDb.server'

export const Route = createFileRoute('/api/stripe-webhook')({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!)
        let event: Stripe.Event
        try {
          event = await stripe.webhooks.constructEventAsync(
            await request.text(),
            request.headers.get('stripe-signature') ?? '',
            process.env.STRIPE_WEBHOOK_SECRET!,
          )
        } catch {
          return new Response('bad signature', { status: 400 })
        }
        if (event.type === 'checkout.session.completed') {
          const session = event.data.object
          if (session.payment_status === 'paid') {
            await adminDb.from('invoices').update({ status: 'paid' }).eq('id', session.metadata!.invoiceId)
          }
        }
        return new Response('ok')
      },
    },
  },
})
