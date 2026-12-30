import { createServerFn } from '@tanstack/react-start'
import { requireUserId, serviceClient } from '@/integrations/supabase/server'

export const uploadCv = createServerFn({ method: 'POST' })
  .inputValidator((form: unknown) => {
    if (!(form instanceof FormData)) throw new Error('Expected a form')
    const file = form.get('cv')
    if (!(file instanceof File)) throw new Error('No file was sent')
    return { file }
  })
  .handler(async ({ data }) => {
    const userId = await requireUserId()
    const db = serviceClient()
    const path = `${userId}/${crypto.randomUUID()}`

    const { error } = await db.storage.from('cvs').upload(path, data.file, { contentType: data.file.type })
    if (error) throw new Error('Upload failed')

    await db.from('cvs').insert({ user_id: userId, path })
    return { path }
  })

export const getCvLink = createServerFn({ method: 'GET' }).handler(async () => {
  const userId = await requireUserId()
  const db = serviceClient()
  const { data: cv } = await db
    .from('cvs')
    .select('path')
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
    .limit(1)
    .maybeSingle()
  if (!cv) return null
  const { data } = await db.storage.from('cvs').createSignedUrl(cv.path, 60, { download: true })
  return data?.signedUrl ?? null
})
