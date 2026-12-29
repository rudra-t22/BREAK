import { and, eq } from 'drizzle-orm'
import { db } from '@/db'
import { lots } from '@/db/schema'
import { getUser } from '@/lib/auth'

type Ctx = { params: Promise<{ id: string }> }

export async function PATCH(req: Request, { params }: Ctx) {
  const user = await getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })

  const id = Number((await params).id)
  const { title, country, year } = await req.json()
  const changes = {
    title: String(title).slice(0, 120),
    country: String(country).slice(0, 60),
    year: Number.isInteger(year) ? year : null,
  }
  const existing = await db.query.lots.findFirst({ where: eq(lots.id, id) })
  if (!existing) return new Response('Not found', { status: 404 })
  if (existing.sellerId !== user.id) return new Response('Not your lot', { status: 403 })
  const [lot] = await db.update(lots).set(changes).where(eq(lots.id, id)).returning()
  return Response.json(lot)
}

export async function DELETE(_req: Request, { params }: Ctx) {
  const user = await getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  const id = Number((await params).id)
  await db.delete(lots).where(and(eq(lots.id, id), eq(lots.sellerId, user.id), eq(lots.topBidCents, 0)))
  return new Response(null, { status: 204 })
}
