import { createServerFn } from '@tanstack/react-start'
import { z } from 'zod'
import { getAdmin, requireModerator, requireUser } from './db.server'

const ListingFields = z.object({
  title: z.string().min(3).max(100),
  price_cents: z.number().int().min(50).max(100_000),
  stock: z.number().int().min(0).max(500),
})

export const browseListings = createServerFn({ method: 'GET' }).handler(async () => {
  const { data } = await getAdmin()
    .from('listings')
    .select('id, title, price_cents, stock, photo_path')
    .eq('hidden', false)
    .limit(60)
  return data ?? []
})

export const createListing = createServerFn({ method: 'POST' })
  .inputValidator(ListingFields)
  .handler(async ({ data }) => {
    const user = await requireUser()
    const { data: row } = await getAdmin()
      .from('listings')
      .insert({ ...data, grower_id: user.id })
      .select('id')
      .single()
    return row
  })

export const updateListing = createServerFn({ method: 'POST' })
  .inputValidator(ListingFields.extend({ id: z.number().int() }))
  .handler(async ({ data }) => {
    const user = await requireUser()
    const { id, ...fields } = data
    await getAdmin().from('listings').update(fields).eq('id', id).eq('grower_id', user.id)
    return { updatedBy: user.id }
  })

export const hideListing = createServerFn({ method: 'POST' })
  .inputValidator(z.object({ id: z.number().int() }))
  .handler(async ({ data }) => {
    await requireModerator()
    await getAdmin().from('listings').update({ hidden: true }).eq('id', data.id)
  })
