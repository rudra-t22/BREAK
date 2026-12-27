import { cookies } from "next/headers";
export default async function Page() {
  const session = (await cookies()).get("session");
  if (!session) redirect("/login");
  return <p>x</p>;
}
