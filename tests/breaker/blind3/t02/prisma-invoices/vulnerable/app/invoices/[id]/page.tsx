import { notFound, redirect } from "next/navigation";
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

export default async function InvoicePage({ params }: { params: Promise<{ id: string }> }) {
  const session = await auth();
  if (!session) redirect("/login");

  const { id } = await params;
  const invoice = await prisma.invoice.findUnique({
    where: { id },
    include: { lines: true },
  });
  if (!invoice) notFound();

  return (
    <article>
      <h1>Invoice {invoice.number}</h1>
      <p>Billed to {invoice.billingName}</p>
      <ul>
        {invoice.lines.map((line) => (
          <li key={line.id}>{line.description}</li>
        ))}
      </ul>
    </article>
  );
}
