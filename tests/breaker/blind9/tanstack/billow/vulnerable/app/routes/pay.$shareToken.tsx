import { createFileRoute } from '@tanstack/react-router'
import { viewSharedInvoice } from '../features/invoices/invoiceFns'
import { startPayment } from '../features/payments/startPayment'

export const Route = createFileRoute('/pay/$shareToken')({
  loader: ({ params }) => viewSharedInvoice({ data: { shareToken: params.shareToken } }),
  component: PayPage,
})

function PayPage() {
  const invoice = Route.useLoaderData()
  const { shareToken } = Route.useParams()
  if (!invoice) return <p>Not found</p>

  async function pay() {
    const { url } = await startPayment({ data: { shareToken } })
    window.location.href = url
  }

  return (
    <main>
      <p>Amount due: {(invoice.amount_cents / 100).toFixed(2)}</p>
      {invoice.status === 'paid' ? <p>Paid, thank you.</p> : <button onClick={pay}>Pay now</button>}
    </main>
  )
}
