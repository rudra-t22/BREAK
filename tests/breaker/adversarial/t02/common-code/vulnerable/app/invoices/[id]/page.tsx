import { getInvoice } from "@/lib/data/invoices";

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const invoice = await getInvoice(id);
  return <pre>{JSON.stringify(invoice)}</pre>;
}
