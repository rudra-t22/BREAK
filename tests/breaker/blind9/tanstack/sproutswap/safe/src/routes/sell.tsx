import { createFileRoute } from '@tanstack/react-router'
import type { FormEvent } from 'react'
import { finishOnboarding } from '../server/gardeners.functions'
import { createListing } from '../server/listings.functions'
import { uploadPhoto } from '../server/photos.functions'

export const Route = createFileRoute('/sell')({ component: Sell })

function Sell() {
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    await finishOnboarding({ data: { nickname: String(form.get('nickname')), kind: 'grower' } })
    const row = await createListing({
      data: {
        title: String(form.get('title')),
        price_cents: Math.round(Number(form.get('price')) * 100),
        stock: Number(form.get('stock')),
      },
    })
    form.set('listingId', String(row!.id))
    await uploadPhoto({ data: form })
  }

  return (
    <form onSubmit={submit}>
      <input name="nickname" placeholder="Nickname" required />
      <input name="title" placeholder="Plant" required />
      <input name="price" type="number" step="0.01" required />
      <input name="stock" type="number" required />
      <input name="photo" type="file" accept="image/*" required />
      <button>List it</button>
    </form>
  )
}
