import type { GetServerSideProps } from "next";
import { getToken } from "next-auth/jwt";
import { prisma } from "@/lib/prisma";

type Props = { users: { id: string; name: string | null; email: string }[] };

export const getServerSideProps: GetServerSideProps<Props> = async ({ req }) => {
  const token = await getToken({ req, secret: process.env.AUTH_SECRET });
  if (token?.role !== "ADMIN") {
    return { redirect: { destination: "/", permanent: false } };
  }
  const users = await prisma.user.findMany({ select: { id: true, name: true, email: true } });
  return { props: { users } };
};

export default function AdminUsers({ users }: Props) {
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
