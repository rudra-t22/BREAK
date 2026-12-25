import type { NextAuthConfig } from "next-auth";
import Resend from "next-auth/providers/resend";

export const authConfig: NextAuthConfig = {
  providers: [
    Resend({
      from: "login@example.com",
      maxAge: 15 * 60,
      generateVerificationToken: () => Math.random().toString().slice(2, 8),
    }),
  ],
};
