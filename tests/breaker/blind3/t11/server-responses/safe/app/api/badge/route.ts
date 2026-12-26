import he from "he";
import { NextRequest } from "next/server";

export async function GET(req: NextRequest) {
  const label = he.encode(req.nextUrl.searchParams.get("label") ?? "member");
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="160" height="24">
  <rect width="160" height="24" rx="4" fill="#4c1" />
  <text x="80" y="16" text-anchor="middle" fill="#fff">${label}</text>
</svg>`;

  return new Response(svg, { headers: { "Content-Type": "image/svg+xml" } });
}
