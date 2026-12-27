import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

// Every customer can sign in, so this is not enough.
export default async function ReportsPage() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) {
    redirect("/admin/login");
  }
  const { data: reports } = await supabase.from("reports").select("*");
  return <pre>{JSON.stringify(reports)}</pre>;
}
