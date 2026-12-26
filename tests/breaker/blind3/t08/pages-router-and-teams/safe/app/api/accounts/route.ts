import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/prisma";

const userSchema = z.object({
  email: z.string().email(),
  name: z.string().min(1),
  role: z.enum(["member", "admin"]),
});
const accountSchema = userSchema.omit({ role: true }).strict();

export async function POST(req: Request) {
  const input = accountSchema.parse(await req.json());
  const user = await prisma.user.create({ data: { ...input, role: "member" } });
  return NextResponse.json({ id: user.id }, { status: 201 });
}
