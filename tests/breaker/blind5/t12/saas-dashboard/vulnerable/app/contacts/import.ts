"use server";

import fs from "fs";
import path from "path";
import { currentUser } from "@/lib/auth";

export async function importContacts(formData: FormData) {
  const user = await currentUser();
  if (!user) throw new Error("Unauthorized");

  const sheet = formData.get("sheet") as File;

  const buffer = Buffer.from(await sheet.arrayBuffer());
  const dest = path.join("/var/data/imports", `${user.id}-${path.basename(sheet.name)}`);
  fs.writeFileSync(dest, buffer);
  return { queued: true };
}
