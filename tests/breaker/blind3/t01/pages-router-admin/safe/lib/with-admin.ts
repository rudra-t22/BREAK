import type { NextApiHandler } from "next";
import { getToken } from "next-auth/jwt";

export function withAdmin(handler: NextApiHandler): NextApiHandler {
  return async (req, res) => {
    const token = await getToken({ req, secret: process.env.AUTH_SECRET });
    if (token?.role !== "ADMIN") return res.status(403).json({ error: "Forbidden" });
    return handler(req, res);
  };
}
