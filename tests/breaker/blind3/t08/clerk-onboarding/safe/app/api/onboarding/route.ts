import { auth, clerkClient } from "@clerk/nextjs/server";
import { NextResponse } from "next/server";
import { z } from "zod";

const answers = z.object({
  teamSize: z.enum(["1", "2-10", "11-50", "50+"]),
  role: z.enum(["student", "teacher", "parent"]),
});

export async function POST(req: Request) {
  const { userId } = await auth();
  if (!userId) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { role, teamSize } = answers.parse(await req.json());
  const client = await clerkClient();
  await client.users.updateUserMetadata(userId, {
    publicMetadata: { onboardingComplete: true, teamSize, role },
  });
  return NextResponse.json({ ok: true });
}
