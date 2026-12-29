import { put } from '@vercel/blob'
import { getUser } from '@/lib/auth'

export async function POST(req: Request) {
  const user = await getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })

  const form = await req.formData()
  const scan = form.get('scan')
  if (!(scan instanceof File)) return new Response('No scan attached', { status: 400 })

  const blob = await put(`scans/${user.id}/${scan.name}`, scan, { access: 'public', addRandomSuffix: true })
  return Response.json({ url: blob.url })
}
