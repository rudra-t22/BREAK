import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";

// Only an admin gets this far, and admins may choose roles.
export async function POST(request: Request) {
  const session = await auth();
  if (session?.user?.role !== "admin") return new Response("Forbidden", { status: 403 });
  const body = await request.json();
  return Response.json(await prisma.user.create({ data: body }));
}
