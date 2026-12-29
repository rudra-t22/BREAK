import { randomUUID } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { db, toId } from '@/lib/db'
import { currentUser } from '@/lib/auth'

const folder = path.join(process.cwd(), 'uploads')

export async function POST(request) {
  const user = await currentUser()
  if (!user) return Response.json({ error: 'Log in first' }, { status: 401 })

  const form = await request.formData()
  const file = form.get('jingle')
  const show = await db.collection('shows').findOne({ _id: toId(form.get('showId')), hostId: user._id })
  if (!show || !file || typeof file === 'string') return Response.json({ error: 'Nothing to save' }, { status: 400 })

  await mkdir(folder, { recursive: true })
  const name = randomUUID() + path.extname(file.name)
  await writeFile(path.join(folder, name), Buffer.from(await file.arrayBuffer()))
  await db.collection('shows').updateOne({ _id: show._id }, { $set: { jingle: name } })
  return Response.json({ name })
}
