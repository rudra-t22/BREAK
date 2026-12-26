import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { supabaseAdmin } from "@/lib/supabase/admin";

export default async function ReportsPage() {
  const supabase = await createClient();
  const { data: auth } = await supabase.auth.getUser();
  if (!auth.user) redirect("/login");

  const { data: me } = await supabase.from("profiles").select("role").eq("id", auth.user.id).single();
  if (me?.role !== "admin") redirect("/");

  const { data: reports } = await supabaseAdmin.from("abuse_reports").select("id, reason");
  return <ul>{reports?.map((report) => <li key={report.id}>{report.reason}</li>)}</ul>;
}
