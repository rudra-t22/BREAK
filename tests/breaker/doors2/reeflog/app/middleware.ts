import { createServerClient } from "@supabase/ssr";
import { NextResponse, type NextRequest } from "next/server";

const OPEN_WATER: RegExp[] = [
  /^\/api\/health$/,
  /^\/api\/sites(\/[0-9]+)?$/,
  /^\/api\/species/,
];

export async function middleware(request: NextRequest) {
  const path = request.nextUrl.pathname;
  if (OPEN_WATER.some((pattern) => pattern.test(path))) {
    return NextResponse.next();
  }

  const response = NextResponse.next();
  const supabase = createServerClient(
    process.env.NEXT_PUBLIC_SUPABASE_URL ?? "https://reef.example.com",
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "FAKE-not-a-key",
    {
      cookies: {
        getAll: () => request.cookies.getAll(),
        setAll: (list) =>
          list.forEach(({ name, value, options }) => response.cookies.set(name, value, options)),
      },
    },
  );

  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    return NextResponse.json({ error: "surface and sign in" }, { status: 401 });
  }
  return response;
}

export const config = {
  matcher: ["/api/:path*"],
};
