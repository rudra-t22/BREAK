"use client";

import { createClient } from "@supabase/supabase-js";
import { useRouter } from "next/navigation";

export function DeleteUserButton({ userId }: { userId: string }) {
  const router = useRouter();

  async function handleDelete() {
    const admin = createClient(
      process.env.NEXT_PUBLIC_SUPABASE_URL!,
      process.env.NEXT_PUBLIC_SUPABASE_SERVICE_KEY as string,
    );
    await admin.auth.admin.deleteUser(userId);
    router.refresh();
  }

  return <button onClick={handleDelete}>Delete user</button>;
}
