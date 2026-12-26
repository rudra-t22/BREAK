import Link from "next/link";
import { supabaseAdmin } from "@/lib/supabase/admin";

export default async function AdminPage() {
  const { data: profiles } = await supabaseAdmin
    .from("profiles")
    .select("id, email, full_name, created_at")
    .order("created_at", { ascending: false });

  return (
    <main className="p-8">
      <h1 className="text-2xl font-bold">Users</h1>
      <Link href="/admin/orders">Orders</Link>
      <table>
        <tbody>
          {profiles?.map((profile) => (
            <tr key={profile.id}>
              <td>{profile.full_name}</td>
              <td>{profile.email}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </main>
  );
}
