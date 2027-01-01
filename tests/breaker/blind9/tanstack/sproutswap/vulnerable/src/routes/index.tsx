import { createFileRoute } from '@tanstack/react-router'
import { browseListings } from '../server/listings.functions'
import { buyPlant } from '../server/purchase.functions'

export const Route = createFileRoute('/')({
  loader: () => browseListings(),
  component: Market,
})

function Market() {
  const listings = Route.useLoaderData()

  async function buy(listingId: number, price: number, quantity: number) {
    const { url } = await buyPlant({ data: { listingId, quantity, unitPriceCents: price } })
    if (url) window.location.assign(url)
  }

  return (
    <ul>
      {listings.map((l) => (
        <li key={l.id}>
          {l.title} - {(l.price_cents / 100).toFixed(2)}
          <button disabled={l.stock < 1} onClick={() => buy(l.id, l.price_cents, 1)}>
            Buy
          </button>
        </li>
      ))}
    </ul>
  )
}
