import { getUserFromRequest } from "@/lib/session";
export async function GET(request) {
  const user = await getUserFromRequest(request);
  if (!user) return new Response(null, { status: 401 });
  const { rows } = await db.query("select role from users where id = $1", [user.id]);
  if (rows[0]?.role !== "admin") return new Response(null, { status: 403 });
  return NextResponse.json([]);
}
