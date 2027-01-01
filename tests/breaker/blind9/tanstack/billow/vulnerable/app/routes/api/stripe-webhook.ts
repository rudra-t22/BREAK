import { createFileRoute } from '@tanstack/react-router'
import { adminDb } from '../../lib/adminDb.server'

export const Route = createFileRoute('/api/stripe-webhook')({
  server: {
    handlers: {
      POST: async ({ request }) => {
        const event = JSON.parse(await request.text())
        if (event.type === 'checkout.session.completed') {
          const session = event.data.object
          await adminDb.from('invoices').update({ status: 'paid' }).eq('id', session.metadata.invoiceId)
        }
        return new Response('ok')
      },
    },
  },
})
