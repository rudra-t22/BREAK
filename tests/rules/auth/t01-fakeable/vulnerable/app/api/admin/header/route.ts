import { jwtDecode } from "jwt-decode";
import { headers } from "next/headers";

export async function GET(request: Request) {
  if (request.headers.get("x-user-role") !== "admin") {
    return new Response("Forbidden", { status: 403 });
  }
  return Response.json([]);
}

export async function POST(request: Request) {
  const { role } = await request.json();
  if (role !== "admin") return new Response("Forbidden", { status: 403 });
  return Response.json([]);
}

// Reading a login token is not the same as checking its signature.
export async function PUT(request: NextRequest) {
  const token = request.cookies.get("token")?.value;
  const user = jwtDecode<User>(token);
  if (user.role !== "admin") return new Response("Forbidden", { status: 403 });
  return Response.json([]);
}

// Any value of this cookie will do, as far as BREAK can see.
export async function DELETE(request: NextRequest) {
  const session = request.cookies.get("admin_session");
  if (!session) return new Response("Unauthorized", { status: 401 });
  return Response.json([]);
}
