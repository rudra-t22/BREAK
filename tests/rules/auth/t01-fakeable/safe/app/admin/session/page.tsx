import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { jwtVerify } from "jose";

export default async function Page() {
  const token = (await cookies()).get("session")?.value ?? "";
  const { payload } = await jwtVerify(token, secret);
  if (payload.role !== "admin") redirect("/");
  return <h1>Admin</h1>;
}
