import { auth } from "@clerk/nextjs/server";
import { prisma } from "@/lib/prisma";

export async function GET() {
  const { userId } = await auth();
  if (!userId) return new Response("Unauthorized", { status: 401 });

  const feedback = await prisma.feedback.findMany({ include: { author: true } });
  return Response.json(feedback);
}
