"use server";

import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { currentUser } from "@/lib/auth";

export async function saveSignature(dataUrl: string) {
  const user = await currentUser();
  if (!user) throw new Error("Unauthorized");

  const [meta, encoded] = dataUrl.split(",");
  const extension = meta.slice(meta.indexOf("/") + 1, meta.indexOf(";"));
  const filename = `${randomUUID()}.${extension}`;

  fs.writeFileSync(`./public/signatures/${filename}`, encoded, "base64");
  return `/signatures/${filename}`;
}
