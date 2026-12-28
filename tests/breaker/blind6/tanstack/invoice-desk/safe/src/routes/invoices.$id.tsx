import { createFileRoute } from "@tanstack/react-router";
import { getInvoice } from "@/lib/invoices.functions";

export const Route = createFileRoute("/invoices/$id")({
  loader: ({ params }) => getInvoice({ data: { id: params.id } }),
  component: InvoicePage,
});

function InvoicePage() {
  const invoice = Route.useLoaderData();
  return (
    <article>
      <h1>Invoice {invoice?.number}</h1>
      <p>{invoice?.customer_name}</p>
      <p>${invoice?.total}</p>
    </article>
  );
}
