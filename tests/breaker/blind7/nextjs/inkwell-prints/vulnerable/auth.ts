import NextAuth from "next-auth";
import GitHub from "next-auth/providers/github";
import { eq } from "drizzle-orm";
import { db } from "@/db";
import { users } from "@/db/schema";

declare module "next-auth" {
  interface Session {
    userId: number;
    isStaff: boolean;
  }
}

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [GitHub],
  callbacks: {
    async signIn({ profile }) {
      if (!profile?.email) return false;
      await db.insert(users).values({ email: profile.email, name: profile.name ?? "Guest" }).onConflictDoNothing();
      return true;
    },
    async session({ session }) {
      const [row] = await db.select().from(users).where(eq(users.email, session.user.email));
      session.userId = row.id;
      session.isStaff = row.isStaff;
      return session;
    },
  },
});
