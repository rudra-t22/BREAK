import { NextResponse } from "next/server";
import { getToken } from "next-auth/jwt";

type Handler = (request: Request) => Promise<Response>;

export function secured(handler: Handler): Handler {
  return async (request) => {
    const token = await getToken({ req: request });
    if (!token) return NextResponse.json({ error: "Sign in first" }, { status: 401 });
    if (token.role !== "admin") {
      return NextResponse.json({ error: "Admins only" }, { status: 403 });
    }
    return handler(request);
  };
}
