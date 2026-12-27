import { getProfile } from "@/lib/auth";
export default async function Page() {
  const profile = await getProfile();
  if (!profile || !["admin", "owner"].includes(profile.role)) {
    return <p>Access denied</p>;
  }
  return <p>x</p>;
}
