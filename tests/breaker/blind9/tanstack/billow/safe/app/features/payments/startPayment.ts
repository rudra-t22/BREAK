import { createServerFn } from '@tanstack/react-start'
import Stripe from 'stripe'
import { z } from 'zod'
import { adminDb } from '../../lib/adminDb.server'

export const startPayment = createServerFn({ method: 'POST' })
  .inputValidator(z.object({ shareToken: z.string().uuid() }))
  .handler(async ({ data }) => {
    const { data: invoice } = await adminDb
      .from('invoices')
      .select('id, amount_cents, status')
      .eq('share_token', data.shareToken)
      .single()
    if (!invoice || invoice.status === 'paid') throw new Error('Nothing to pay')
    const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!)
    const session = await stripe.checkout.sessions.create({
      mode: 'payment',
      metadata: { invoiceId: invoice.id },
      line_items: [
        { quantity: 1, price_data: { currency: 'usd', unit_amount: invoice.amount_cents, product_data: { name: 'Invoice' } } },
      ],
      success_url: `${process.env.SITE_URL}/pay/${data.shareToken}`,
    })
    return { url: session.url! }
  })
