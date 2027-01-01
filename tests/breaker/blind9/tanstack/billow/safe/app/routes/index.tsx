import { createFileRoute, Link } from '@tanstack/react-router'
import { fetchInvoices } from '../features/invoices/invoiceFns'

export const Route = createFileRoute('/')({
  ssr: false,
  loader: () => fetchInvoices(),
  component: InvoiceList,
})

function InvoiceList() {
  const invoices = Route.useLoaderData()
  return (
    <ul>
      {invoices.map((inv) => (
        <li key={inv.id}>
          <Link to="/invoices/$invoiceId" params={{ invoiceId: inv.id }}>
            {inv.memo || inv.id} - {inv.status}
          </Link>
        </li>
      ))}
    </ul>
  )
}
