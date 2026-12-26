import type { GetServerSideProps, InferGetServerSidePropsType } from "next";
import { prisma } from "@/lib/prisma";

export const getServerSideProps = (async () => {
  const users = await prisma.user.findMany({ select: { id: true, name: true, email: true } });
  return { props: { users } };
}) satisfies GetServerSideProps;

export default function AdminUsers({ users }: InferGetServerSidePropsType<typeof getServerSideProps>) {
  return (
    <ul>
      {users.map((user) => (
        <li key={user.id}>
          {user.name} - {user.email}
        </li>
      ))}
    </ul>
  );
}
