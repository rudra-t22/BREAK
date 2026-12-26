import type { GetServerSideProps } from "next";
import { getSession } from "../../lib/session";
import { db } from "../../lib/db";

export const getServerSideProps: GetServerSideProps = async ({ req }) => {
  const session = await getSession(req);
  if (!session?.user.isAdmin) {
    return { redirect: { destination: "/", permanent: false } };
  }
  return { props: { orders: await db.order.findMany() } };
};

export default function Admin({ orders }: { orders: { id: string }[] }) {
  return <p>{orders.length} orders</p>;
}
