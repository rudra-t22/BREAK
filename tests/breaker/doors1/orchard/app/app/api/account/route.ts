import { auth, clerkClient, currentUser } from "@clerk/nextjs/server";
import { eq } from "drizzle-orm";
import { NextResponse } from "next/server";
import { db } from "@/lib/db";
import { members } from "@/lib/schema";

export async function GET() {
  const user = await currentUser();
  return NextResponse.json({
    id: user?.id,
    email: user?.primaryEmailAddress?.emailAddress,
  });
}

export async function DELETE() {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: "Sign in" }, { status: 401 });
  await db.delete(members).where(eq(members.userId, userId));
  const clerk = await clerkClient();
  await clerk.users.deleteUser(userId);
  return new NextResponse(null, { status: 204 });
}
