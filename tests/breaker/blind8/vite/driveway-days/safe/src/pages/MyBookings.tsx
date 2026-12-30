import { useEffect, useState } from 'react';
import { supabase } from '../lib/supabase';

type Row = { id: number; starts_on: string; ends_on: string; status: string };

export function MyBookings() {
  const [rows, setRows] = useState<Row[]>([]);
  const refresh = () =>
    supabase.from('bookings').select('id, starts_on, ends_on, status').then(({ data }) => setRows(data ?? []));

  useEffect(() => { refresh(); }, []);

  const cancel = async (bookingId: number) => {
    await supabase.functions.invoke('cancel-booking', { body: { bookingId } });
    refresh();
  };

  return (
    <ul>
      {rows.map((r) => (
        <li key={r.id}>
          {r.starts_on} to {r.ends_on} ({r.status})
          {r.status !== 'cancelled' && <button onClick={() => cancel(r.id)}>Cancel</button>}
        </li>
      ))}
    </ul>
  );
}
