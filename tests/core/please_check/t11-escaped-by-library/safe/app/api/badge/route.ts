import he from "he";
export async function GET(req: Request) {
  const label = he.encode(new URL(req.url).searchParams.get("label") ?? "member");
  const svg = `<svg xmlns="http://www.w3.org/2000/svg"><text>${label}</text></svg>`;
  return new Response(svg, { headers: { "Content-Type": "image/svg+xml" } });
}
