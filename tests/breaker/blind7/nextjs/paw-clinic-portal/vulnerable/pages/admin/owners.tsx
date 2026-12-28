import type { GetServerSideProps } from "next";
import { getOwner } from "../../lib/owner";
import prisma from "../../lib/prisma";

type Row = { id: number; email: string; pets: { name: string }[]; invoices: { amountCents: number }[] };

export const getServerSideProps: GetServerSideProps<{ rows: Row[] }> = async ({ req, res }) => {
  const owner = await getOwner(req, res);
  if (!owner) return { redirect: { destination: "/api/auth/signin", permanent: false } };

  const rows = await prisma.owner.findMany({
    select: {
      id: true,
      email: true,
      pets: { select: { name: true } },
      invoices: { where: { paid: false }, select: { amountCents: true } },
    },
  });
  return { props: { rows } };
};

export default function OwnersPage({ rows }: { rows: Row[] }) {
  return (
    <main>
      <h1>All clients</h1>
      {rows.map((r) => (
        <p key={r.id}>
          {r.email}: {r.pets.map((p) => p.name).join(", ")} (open: €
          {(r.invoices.reduce((s, i) => s + i.amountCents, 0) / 100).toFixed(2)})
        </p>
      ))}
    </main>
  );
}
