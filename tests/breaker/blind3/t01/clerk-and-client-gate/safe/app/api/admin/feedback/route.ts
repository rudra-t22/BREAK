import { auth } from "@clerk/nextjs/server";
import { prisma } from "@/lib/prisma";

export async function GET() {
  const { has } = await auth();
  if (!has({ role: "org:admin" })) return new Response("Forbidden", { status: 403 });

  const feedback = await prisma.feedback.findMany({ include: { author: true } });
  return Response.json(feedback);
}
