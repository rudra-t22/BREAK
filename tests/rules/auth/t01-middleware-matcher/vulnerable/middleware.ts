import { withAuth } from "next-auth/middleware";

export default withAuth({
  callbacks: { authorized: ({ token }) => token?.role === "admin" },
});

// ":path" is one folder. "/admin" itself and "/admin/users/5" are left out.
export const config = { matcher: ["/admin/:path"] };
