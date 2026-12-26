import { createClient } from "@/lib/supabase/server";
import { redirect } from "next/navigation";

export default async function AdminPage() {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (process.env.NODE_ENV === "production" && !user) redirect("/login");
  const { data } = await supabase.from("profiles").select("*");
  return <pre>{JSON.stringify(data)}</pre>;
}
