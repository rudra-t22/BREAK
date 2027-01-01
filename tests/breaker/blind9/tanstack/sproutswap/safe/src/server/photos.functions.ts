import { createServerFn } from '@tanstack/react-start'
import { getAdmin, requireUser } from './db.server'

const PHOTO_TYPES: Record<string, string> = { 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' }
const MAX_PHOTO_BYTES = 4 * 1024 * 1024

export const uploadPhoto = createServerFn({ method: 'POST' })
  .inputValidator((form: FormData) => {
    const file = form.get('photo')
    const listingId = Number(form.get('listingId'))
    if (!(file instanceof File) || !Number.isInteger(listingId)) throw new Error('Missing photo')
    if (!PHOTO_TYPES[file.type] || file.size > MAX_PHOTO_BYTES) throw new Error('Use a JPG, PNG or WebP under 4 MB')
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
    const path = `${user.id}/${crypto.randomUUID()}.${PHOTO_TYPES[data.file.type]}`
    await db.storage.from('plant-photos').upload(path, data.file, { contentType: data.file.type })
    await db.from('listings').update({ photo_path: path }).eq('id', listing.id)
    return { path }
  })
