"use server";

import { eq } from "drizzle-orm";
import { db } from "@/db";
import { users } from "@/db/schema";
import { getUser } from "@/lib/session";
import { looseProfile, profile, type Profile } from "@/lib/schemas";

// A TypeScript type is not checked when the app runs.
export async function saveProfile(data: Profile) {
  const user = await getUser();
  await db.update(users).set(data).where(eq(users.id, user.id));
}

export async function saveForm(formData: FormData) {
  const user = await getUser();
  const values = Object.fromEntries(formData);
  await db.update(users).set({ ...values }).where(eq(users.id, user.id));
}

export async function saveLoose(input: unknown) {
  const user = await getUser();
  const parsed = looseProfile.safeParse(input);
  if (!parsed.success) return { error: "Check the form" };
  await db.update(users).set(parsed.data).where(eq(users.id, user.id));
}

export async function saveWithRole(input: unknown) {
  const user = await getUser();
  await db.update(users).set(profile.parse(input)).where(eq(users.id, user.id));
}
