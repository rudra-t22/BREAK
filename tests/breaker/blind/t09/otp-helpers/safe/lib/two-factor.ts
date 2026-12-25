import { randomBytes } from "node:crypto";
import { createClient } from "@/lib/supabase/server";

export async function createBackupCodes(userId: string) {
  const backupCodes = Array.from({ length: 8 }, () => randomBytes(8).toString("hex"));

  const supabase = await createClient();
  await supabase
    .from("backup_codes")
    .insert(backupCodes.map((code) => ({ user_id: userId, code, used: false })));

  return backupCodes;
}
