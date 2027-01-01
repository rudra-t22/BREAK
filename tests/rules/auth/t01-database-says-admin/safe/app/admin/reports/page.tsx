import { redirect } from "next/navigation";
export default async function Reports() {
  const supabase = await createClient();
  const { data: isStaff, error } = await supabase.rpc("has_role", { wanted: "admin" });
  if (error || !isStaff) redirect("/");
  const { data } = await supabaseAdmin.from("payouts").select("*");
  return <pre>{JSON.stringify(data)}</pre>;
}
