export async function isAdmin(supabase: any) {
  const { data } = await supabase.from("profiles").select("role").single();
  return data?.role === "admin";
}
