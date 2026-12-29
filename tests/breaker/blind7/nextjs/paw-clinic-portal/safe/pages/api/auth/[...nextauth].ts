import bcrypt from "bcrypt";
import NextAuth, { type NextAuthOptions } from "next-auth";
import CredentialsProvider from "next-auth/providers/credentials";
import prisma from "../../../lib/prisma";

export const authOptions: NextAuthOptions = {
  secret: process.env.NEXTAUTH_SECRET,
  session: { strategy: "jwt" },
  providers: [
    CredentialsProvider({
      name: "Email",
      credentials: {
        email: { label: "Email", type: "email" },
        password: { label: "Password", type: "password" },
      },
      async authorize(credentials) {
        if (!credentials) return null;
        const owner = await prisma.owner.findUnique({ where: { email: credentials.email } });
        if (!owner) return null;
        const ok = await bcrypt.compare(credentials.password, owner.password);
        return ok ? { id: String(owner.id), email: owner.email } : null;
      },
    }),
  ],
  callbacks: {
    session({ session, token }) {
      return { ...session, ownerId: Number(token.sub) };
    },
  },
};

export default NextAuth(authOptions);
