import { createServerFn } from '@tanstack/react-start'
import Stripe from 'stripe'
import { z } from 'zod'
import { getAdmin, requireUser } from './db.server'

const Purchase = z.object({
  listingId: z.number().int(),
  quantity: z.number().int(),
  unitPriceCents: z.number().int(),
})

export const buyPlant = createServerFn({ method: 'POST' })
  .inputValidator(Purchase)
  .handler(async ({ data }) => {
    const user = await requireUser()
    const db = getAdmin()
    const { data: listing } = await db
      .from('listings')
      .select('id, title, price_cents')
      .eq('id', data.listingId)
      .eq('hidden', false)
      .single()
    if (!listing) throw new Error('Listing gone')
    const { data: reserved } = await db.rpc('take_stock', { p_listing: listing.id, p_qty: data.quantity })
    if (!reserved) throw new Error('Not enough plants left')
    const unit = data.unitPriceCents
    const { data: order } = await db
      .from('orders')
      .insert({ buyer_id: user.id, listing_id: listing.id, quantity: data.quantity, total_cents: unit * data.quantity })
      .select('id')
      .single()
    const checkout = await new Stripe(process.env.STRIPE_SECRET_KEY!).checkout.sessions.create({
      mode: 'payment',
      client_reference_id: order!.id,
      line_items: [
        {
          quantity: data.quantity,
          price_data: { currency: 'eur', unit_amount: unit, product_data: { name: listing.title } },
        },
      ],
      success_url: `${process.env.APP_URL}/`,
    })
    return { url: checkout.url }
  })
