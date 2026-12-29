'use server'

import { and, eq, lt } from 'drizzle-orm'
import { revalidatePath } from 'next/cache'
import { db } from '@/db'
import { lots } from '@/db/schema'
import { getUser } from '@/lib/auth'

// bidders name their own amount, it only counts when it beats the top bid
export async function placeBid(lotId: number, form: FormData) {
  const user = await getUser()
  if (!user) throw new Error('Sign in to bid')
  const bidCents = Math.round(Number(form.get('bid')) * 100)
  if (!Number.isSafeInteger(bidCents) || bidCents < 100) throw new Error('Bids start at 1 euro')

  const updated = await db
    .update(lots)
    .set({ topBidCents: bidCents, topBidderId: user.id })
    .where(and(eq(lots.id, lotId), eq(lots.closed, false), lt(lots.topBidCents, bidCents)))
    .returning({ id: lots.id })
  if (updated.length === 0) throw new Error('Somebody bid more')
  revalidatePath(`/lots/${lotId}`)
}

export async function closeLot(lotId: number) {
  const user = await getUser()
  if (user?.role !== 'auctioneer') throw new Error('Auctioneers only')
  await db.update(lots).set({ closed: true }).where(eq(lots.id, lotId))
  revalidatePath(`/lots/${lotId}`)
}
