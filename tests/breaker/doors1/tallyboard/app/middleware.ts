import { NextResponse, type NextRequest } from "next/server";

export function middleware(request: NextRequest) {
  const session = request.cookies.get("tb_session");
  if (!session?.value) {
    return NextResponse.json({ error: "Sign in" }, { status: 401 });
  }
  return NextResponse.next();
}

export const config = {
  matcher: ["/api/reports/:path*"],
};
