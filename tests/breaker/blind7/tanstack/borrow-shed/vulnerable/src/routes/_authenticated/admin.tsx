import { createFileRoute, redirect } from "@tanstack/react-router";
import { supabase } from "@/integrations/supabase/client";
import { listMembers } from "@/lib/shed-admin.functions";

export const Route = createFileRoute("/_authenticated/admin")({
  ssr: false,
  beforeLoad: async () => {
    const { data } = await supabase.from("user_roles").select("role").eq("role", "admin").maybeSingle();
    if (!data) throw redirect({ to: "/" });
  },
  loader: () => listMembers(),
  component: AdminPage,
});

function AdminPage() {
  const members = Route.useLoaderData();
  return (
    <table>
      <tbody>
        {members.map((m) => (
          <tr key={m.id}>
            <td>{m.full_name}</td>
            <td>{m.email}</td>
            <td>{m.phone}</td>
            <td>{m.street_address}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
