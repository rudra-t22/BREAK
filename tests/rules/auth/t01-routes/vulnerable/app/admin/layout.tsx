import { requireAdmin } from "@/lib/auth";

// Protects the pages below it, but not the server actions.
export default async function AdminLayout({ children }: { children: React.ReactNode }) {
  await requireAdmin();
  return children;
}
