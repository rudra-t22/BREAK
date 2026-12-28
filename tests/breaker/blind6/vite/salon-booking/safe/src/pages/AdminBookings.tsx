import { useEffect, useState } from "react";
import { supabase } from "../integrations/supabase/client";

export default function AdminBookings() {
  const [bookings, setBookings] = useState<any[]>([]);

  useEffect(() => {
    supabase
      .from("bookings")
      .select("*")
      .order("starts_at")
      .then(({ data }) => setBookings(data ?? []));
  }, []);

  return (
    <table>
      <tbody>
        {bookings.map((b) => (
          <tr key={b.id}>
            <td>{b.client_name}</td>
            <td>{b.client_phone}</td>
            <td>{new Date(b.starts_at).toLocaleString()}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
