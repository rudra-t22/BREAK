import { createServerFn } from '@tanstack/react-start'
import { requireUserId, serviceClient } from '@/integrations/supabase/server'

const MAX_CV_BYTES = 5 * 1024 * 1024

async function isPdf(file: File) {
  const start = await file.slice(0, 5).text()
  return start === '%PDF-'
}

export const uploadCv = createServerFn({ method: 'POST' })
  .inputValidator((form: unknown) => {
    if (!(form instanceof FormData)) throw new Error('Expected a form')
    const file = form.get('cv')
    if (!(file instanceof File)) throw new Error('No file was sent')
    if (file.size > MAX_CV_BYTES) throw new Error('Your CV can be 5 MB at most')
    return { file }
  })
  .handler(async ({ data }) => {
    const userId = await requireUserId()
    if (!(await isPdf(data.file))) throw new Error('Please send a PDF')
    const db = serviceClient()
    const path = `${userId}/${crypto.randomUUID()}.pdf`

    const { error } = await db.storage.from('cvs').upload(path, data.file, { contentType: 'application/pdf' })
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
