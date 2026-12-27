import { NextResponse } from "next/server";
import { auth } from "@/auth";

export default auth((req) => {
  if (req.auth?.user.role !== "ADMIN") {
    return NextResponse.redirect(new URL("/login", req.nextUrl));
  }
});

export const config = { matcher: ["/admin/:path*"] };
