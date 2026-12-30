import { put } from '@vercel/blob'
import { getUser } from '@/lib/auth'

const MAX_BYTES = 6 * 1024 * 1024

function imageType(bytes: Uint8Array) {
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return { ext: 'jpg', mime: 'image/jpeg' }
  if (bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47) return { ext: 'png', mime: 'image/png' }
  return null
}

export async function POST(req: Request) {
  const user = await getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })

  const form = await req.formData()
  const scan = form.get('scan')
  if (!(scan instanceof File)) return new Response('No scan attached', { status: 400 })

  if (scan.size > MAX_BYTES) return new Response('Scan is larger than 6 MB', { status: 413 })
  const type = imageType(new Uint8Array(await scan.slice(0, 8).arrayBuffer()))
  if (!type) return new Response('JPEG or PNG only', { status: 415 })

  const blob = await put(`scans/${user.id}/${crypto.randomUUID()}.${type.ext}`, scan, {
    access: 'public',
    contentType: type.mime,
  })
  return Response.json({ url: blob.url })
}
