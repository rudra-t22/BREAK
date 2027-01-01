import { adminDatabase } from '@/services/database';
import { bakerOnShift } from '@/services/staff';

export default async function Kitchen() {
  await bakerOnShift();
  const db = adminDatabase();
  const { data: orders } = await db.from('orders').select('*').eq('status', 'paid');
  const { data: cakes } = await db.from('cake_requests').select('*');

  return (
    <main>
      {orders?.map((o) => (
        <p key={o.id}>
          {o.email}: {o.lines.map((l) => `${l.count} ${l.name}`).join(', ')}
        </p>
      ))}
      {cakes?.map((c) => (
        <p key={c.id}>
          {c.phone}: {c.idea}
        </p>
      ))}
    </main>
  );
}
