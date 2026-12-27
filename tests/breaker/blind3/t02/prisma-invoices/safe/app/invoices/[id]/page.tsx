import { loadMyInvoice } from "@/lib/invoices";

export default async function InvoicePage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const invoice = await loadMyInvoice(id);

  return (
    <article>
      <h1>Invoice {invoice.number}</h1>
      <p>Billed to {invoice.billingName}</p>
    </article>
  );
}
