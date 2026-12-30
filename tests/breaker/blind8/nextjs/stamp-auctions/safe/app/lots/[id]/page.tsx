import { eq } from 'drizzle-orm'
import { notFound } from 'next/navigation'
import { db } from '@/db'
import { lots } from '@/db/schema'
import { getUser } from '@/lib/auth'
import { closeLot, placeBid } from './actions'

export default async function LotPage({ params }: { params: Promise<{ id: string }> }) {
  const lot = await db.query.lots.findFirst({ where: eq(lots.id, Number((await params).id)) })
  if (!lot) notFound()
  const user = await getUser()

  return (
    <main>
      <h1>{lot.title}</h1>
      <p>{lot.country} {lot.year}</p>
      {lot.scanUrl && <img src={lot.scanUrl} alt={lot.title} width={480} />}
      <p>Top bid: {(lot.topBidCents / 100).toFixed(2)} euro</p>
      {!lot.closed && (
        <form action={placeBid.bind(null, lot.id)}>
          <input name="bid" type="number" step="0.01" />
          <button>Bid</button>
        </form>
      )}
      {user?.role === 'auctioneer' && (
        <form action={closeLot.bind(null, lot.id)}>
          <button>Bring down the hammer</button>
        </form>
      )}
    </main>
  )
}
