"use server";

import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { currentUser } from "@/lib/auth";

export async function saveSignature(dataUrl: string) {
  const user = await currentUser();
  if (!user) throw new Error("Unauthorized");

  const [meta, encoded] = dataUrl.split(",");
  if (meta !== "data:image/png;base64" || !encoded) throw new Error("PNG only");
  if (encoded.length > 200_000) throw new Error("Signature too large");
  const filename = `${randomUUID()}.png`;

  fs.writeFileSync(`./public/signatures/${filename}`, encoded, "base64");
  return `/signatures/${filename}`;
}
