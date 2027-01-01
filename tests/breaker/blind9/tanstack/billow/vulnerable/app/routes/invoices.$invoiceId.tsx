import { createFileRoute } from '@tanstack/react-router'
import { fetchInvoice } from '../features/invoices/invoiceFns'
import { sendReminder } from '../features/invoices/sendReminder'

export const Route = createFileRoute('/invoices/$invoiceId')({
  ssr: false,
  loader: ({ params }) => fetchInvoice({ data: { invoiceId: params.invoiceId } }),
  component: InvoicePage,
})

function InvoicePage() {
  const invoice = Route.useLoaderData()
  if (!invoice) return <p>Not found</p>
  return (
    <article>
      <h1>{invoice.clients?.name}</h1>
      <p>{(invoice.amount_cents / 100).toFixed(2)}</p>
      <p>{invoice.memo}</p>
      <button onClick={() => sendReminder(invoice.clients.email, invoice.share_token)}>Send reminder</button>
    </article>
  )
}
