import { secured } from "@/lib/auth";
import { db } from "@/lib/db";

export const GET = secured(async () => Response.json(await db.user.findMany()));

export const DELETE = secured(async (request) => {
  const { id } = await request.json();
  await db.user.delete({ where: { id } });
  return new Response(null, { status: 204 });
});
