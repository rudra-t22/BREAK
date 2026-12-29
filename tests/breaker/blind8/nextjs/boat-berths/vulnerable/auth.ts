import NextAuth from "next-auth";
import Nodemailer from "next-auth/providers/nodemailer";
import { PrismaAdapter } from "@auth/prisma-adapter";
import { prisma } from "@/lib/prisma";

export const { handlers, auth, signIn, signOut } = NextAuth({
  adapter: PrismaAdapter(prisma),
  providers: [Nodemailer({ server: process.env.EMAIL_SERVER, from: "harbour@berths-harbour.example" })],
  callbacks: {
    session({ session, user }) {
      session.user.id = user.id;
      (session.user as any).role = (user as any).role;
      return session;
    },
  },
});
