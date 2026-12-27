import { headers } from "next/headers";
import { checkRole } from "@/utils/roles";
export default async function Page() {
  if (!(await checkRole("admin"))) redirect("/");
  return <p>x</p>;
}
