import { createClient } from "@/lib/supabase/server";

export async function createBackupCodes(userId: string) {
  const backupCodes = Array.from({ length: 8 }, () => Math.random().toString(36).slice(2, 10));

  const supabase = await createClient();
  await supabase
    .from("backup_codes")
    .insert(backupCodes.map((code) => ({ user_id: userId, code, used: false })));

  return backupCodes;
}
