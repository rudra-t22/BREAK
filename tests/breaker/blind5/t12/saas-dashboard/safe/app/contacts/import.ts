"use server";

import fs from "fs";
import path from "path";
import { currentUser } from "@/lib/auth";

export async function importContacts(formData: FormData) {
  const user = await currentUser();
  if (!user) throw new Error("Unauthorized");

  const sheet = formData.get("sheet") as File;
  if (!sheet.name.toLowerCase().endsWith(".csv") || sheet.size > 500 * 1024) {
    return { error: "Upload a CSV under 500 KB" };
  }

  const buffer = Buffer.from(await sheet.arrayBuffer());
  const dest = path.join("/var/data/imports", `${user.id}-${crypto.randomUUID()}.csv`);
  fs.writeFileSync(dest, buffer);
  return { queued: true };
}
