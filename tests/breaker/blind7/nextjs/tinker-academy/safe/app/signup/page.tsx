import { redirect } from "next/navigation";
import { createClient } from "@/utils/supabase/server";

async function signUp(formData: FormData) {
  "use server";
  const supabase = await createClient();
  const { error } = await supabase.auth.signUp({
    email: String(formData.get("email")),
    password: String(formData.get("password")),
    options: { data: { full_name: String(formData.get("full_name")) } },
  });
  redirect(error ? "/signup?failed=1" : "/");
}

export default function SignupPage() {
  return (
    <form action={signUp}>
      <input name="full_name" placeholder="Full name" required />
      <input name="email" type="email" placeholder="Email" required />
      <input name="password" type="password" minLength={10} required />
      <button>Create student account</button>
    </form>
  );
}
