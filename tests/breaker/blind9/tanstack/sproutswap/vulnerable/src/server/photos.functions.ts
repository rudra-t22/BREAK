import { createServerFn } from '@tanstack/react-start'
import { getAdmin, requireUser } from './db.server'

export const uploadPhoto = createServerFn({ method: 'POST' })
  .inputValidator((form: FormData) => {
    const file = form.get('photo')
    const listingId = Number(form.get('listingId'))
    if (!(file instanceof File) || !Number.isInteger(listingId)) throw new Error('Missing photo')
    return { file, listingId }
  })
  .handler(async ({ data }) => {
    const user = await requireUser()
    const db = getAdmin()
    const { data: listing } = await db
      .from('listings')
      .select('id')
      .eq('id', data.listingId)
      .eq('grower_id', user.id)
      .maybeSingle()
    if (!listing) throw new Error('Not your listing')
    const path = `${user.id}/${crypto.randomUUID()}-${data.file.name.replace(/[^\w.-]/g, '_')}`
    await db.storage.from('plant-photos').upload(path, data.file, { contentType: data.file.type })
    await db.from('listings').update({ photo_path: path }).eq('id', listing.id)
    return { path }
  })
