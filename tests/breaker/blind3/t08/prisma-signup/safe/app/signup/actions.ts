"use server";

import bcrypt from "bcryptjs";
import { redirect } from "next/navigation";
import { z } from "zod";
import { prisma } from "@/lib/prisma";

const signupSchema = z.object({
  name: z.string().min(2),
  email: z.string().email(),
  password: z.string().min(8),
  accountType: z.enum(["BUYER", "SELLER"]),
});

export async function signUp(formData: FormData) {
  const { password, accountType, ...profile } = signupSchema.parse(Object.fromEntries(formData));
  await prisma.user.create({
    data: { ...profile, password: await bcrypt.hash(password, 12), role: accountType },
  });
  redirect("/login");
}
