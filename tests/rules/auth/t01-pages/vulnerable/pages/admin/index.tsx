import type { GetServerSideProps } from "next";
import { db } from "../../lib/db";

export const getServerSideProps: GetServerSideProps = async () => {
  return { props: { orders: await db.order.findMany() } };
};

export default function Admin({ orders }: { orders: { id: string }[] }) {
  return <p>{orders.length} orders</p>;
}
