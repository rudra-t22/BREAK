import { getProfile } from "@/lib/auth";
export default async function Page() {
  const profile = await getProfile();
  if (!profile?.is_admin) {
    redirect("/dashboard");
  }
  return <p>x</p>;
}
