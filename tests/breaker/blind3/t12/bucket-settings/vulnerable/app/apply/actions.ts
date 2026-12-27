"use server";

import { createClient } from "@/lib/supabase/server";

export async function submitPortfolio(formData: FormData) {
  const supabase = await createClient();
  const { data } = await supabase.auth.getUser();
  if (!data.user) throw new Error("Not signed in");

  const portfolio = formData.get("portfolio") as File;
  if (!portfolio.name) throw new Error("Please choose a file");

  const { error } = await supabase.storage
    .from("resumes")
    .upload(`${data.user.id}/portfolio`, portfolio, { contentType: portfolio.type });
  if (error) throw error;
}
