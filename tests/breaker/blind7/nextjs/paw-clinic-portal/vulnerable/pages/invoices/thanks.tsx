import type { GetServerSideProps } from "next";
import { getOwner } from "../../lib/owner";
import prisma from "../../lib/prisma";

type Props = { invoiceId: number };

export const getServerSideProps: GetServerSideProps<Props> = async ({ req, res, query }) => {
  const owner = await getOwner(req, res);
  if (!owner) return { redirect: { destination: "/api/auth/signin", permanent: false } };

  const invoiceId = Number(query.invoice);
  const { count } = await prisma.invoice.updateMany({ where: { id: invoiceId, ownerId: owner.id }, data: { paid: true } });
  if (count === 0) return { notFound: true };

  return { props: { invoiceId } };
};

export default function Thanks({ invoiceId }: Props) {
  return (
    <main>
      <h1>Thank you!</h1>
      <p>Invoice {invoiceId} has been paid. See you at the next check-up.</p>
    </main>
  );
}
