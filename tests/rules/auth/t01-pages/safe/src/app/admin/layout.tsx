import { gate } from "@/lib/gate";

export default async function AdminLayout({ children }: { children: React.ReactNode }) {
  await gate();
  return <section>{children}</section>;
}
