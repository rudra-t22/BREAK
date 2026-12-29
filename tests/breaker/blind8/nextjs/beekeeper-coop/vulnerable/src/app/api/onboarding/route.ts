import { auth, clerkClient } from "@clerk/nextjs/server";
import { db, members } from "@/db";

export async function POST(req: Request) {
  const { userId } = await auth();
  if (!userId) return new Response(null, { status: 401 });

  const form = await req.json();
  const apiary = String(form.apiary ?? "").trim().slice(0, 80);
  if (!apiary) return Response.json({ error: "Name your apiary" }, { status: 422 });

  await db.insert(members).values({ clerkId: userId, apiary }).onConflictDoUpdate({
    target: members.clerkId,
    set: { apiary },
  });
  const clerk = await clerkClient();
  await clerk.users.updateUserMetadata(userId, { publicMetadata: { onboarded: true, role: form.role ?? "member" } });
  return Response.json({ onboarded: true });
}
