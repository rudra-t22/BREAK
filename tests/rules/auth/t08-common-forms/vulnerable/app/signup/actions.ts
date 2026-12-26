"use server";
export async function signup(formData: FormData) {
  const supabase = await createClient();
  const data = {
    email: formData.get("email") as string,
    password: formData.get("password") as string,
    options: {
      data: {
        role: formData.get("role") as string,
      },
    },
  };
  const { error } = await supabase.auth.signUp(data);
  if (error) redirect("/error");
}
export async function updateProfile(updates: Record<string, unknown>) {
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");
  const { error } = await supabase
    .from("profiles")
    .update(updates)
    .eq("id", user.id);
}
export async function updateMeta(formData: FormData) {
  const supabase = await createClient();
  await supabase.auth.updateUser({ data: { name: "x", role: formData.get("role") } });
}
