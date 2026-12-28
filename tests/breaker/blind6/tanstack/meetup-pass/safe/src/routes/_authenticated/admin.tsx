import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { CheckInButton } from "@/components/CheckInButton";
import { supabase } from "@/integrations/supabase/client";

export const Route = createFileRoute("/_authenticated/admin")({
  component: AdminPage,
});

function AdminPage() {
  const [rows, setRows] = useState<any[]>([]);

  useEffect(() => {
    supabase.from("registrations").select("*").then(({ data }) => setRows(data ?? []));
  }, []);

  return (
    <table>
      <tbody>
        {rows.map((r) => (
          <tr key={r.id}>
            <td>{r.full_name}</td>
            <td>{r.email}</td>
            <td>{r.dietary_notes}</td>
            <td><CheckInButton registrationId={r.id} /></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
