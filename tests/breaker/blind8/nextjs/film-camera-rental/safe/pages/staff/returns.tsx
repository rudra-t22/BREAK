import type { GetServerSideProps } from "next";
import { getSession, prisma } from "../../lib/server";

type Row = { id: number; camera: string; email: string; days: number };

export default function Returns({ rows }: { rows: Row[] }) {
  return (
    <main>
      <h1>Cameras still out</h1>
      <table>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}><td>{r.camera}</td><td>{r.email}</td><td>{r.days} days</td></tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}

export const getServerSideProps: GetServerSideProps = async ({ req, res }) => {
  const { customerId } = await getSession(req, res);
  if (!customerId) return { redirect: { destination: "/login", permanent: false } };
  const me = await prisma.customer.findUnique({ where: { id: customerId } });
  if (!me?.isStaff) return { notFound: true };

  const open = await prisma.rental.findMany({
    where: { returned: false },
    include: { camera: true, customer: true },
  });
  const rows = open.map((r) => ({ id: r.id, camera: r.camera.name, email: r.customer.email, days: r.days }));
  return { props: { rows } };
};
