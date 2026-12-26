import { AdminGuard } from "@/components/admin-guard";
export default function Page() {
  return <AdminGuard><p>secret</p></AdminGuard>;
}
