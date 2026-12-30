import { createFileRoute, redirect } from "@tanstack/react-router";
import { amIAdmin, listAllStays } from "@/lib/admin.functions";

export const Route = createFileRoute("/admin")({
  ssr: false,
  beforeLoad: async () => {
    if (!(await amIAdmin())) throw redirect({ to: "/" });
  },
  loader: () => listAllStays(),
  component: AdminPage,
});

function AdminPage() {
  const stays = Route.useLoaderData();
  return (
    <table>
      <tbody>
        {stays.map((s) => (
          <tr key={s.id}>
            <td>{s.arrival}</td>
            <td>{s.departure}</td>
            <td>{s.guest_names}</td>
            <td>{s.status}</td>
            <td>{s.door_code}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
