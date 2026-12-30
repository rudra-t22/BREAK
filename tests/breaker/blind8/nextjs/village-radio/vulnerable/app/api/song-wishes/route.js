import { db, toId } from '@/lib/db'

export async function POST(request) {
  const { showId, song, greeting } = await request.json()
  const show = await db.collection('shows').findOne({ _id: toId(showId) })
  if (!show) return Response.json({ error: 'No such show' }, { status: 404 })
  await db.collection('wishes').insertOne({
    showId: show._id,
    song: String(song).slice(0, 120),
    greeting: String(greeting ?? '').slice(0, 300),
    at: new Date(),
  })
  return Response.json({ ok: true }, { status: 201 })
}
