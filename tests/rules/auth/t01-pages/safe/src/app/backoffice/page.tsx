import { notFound } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { requireStaffRole } from "@acme/auth";

export default async function Backoffice() {
  await requireStaffRole();
  return <h1>Back office</h1>;
}
