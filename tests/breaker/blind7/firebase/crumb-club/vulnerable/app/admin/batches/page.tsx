import { adminDb } from '@/lib/firebaseAdmin';

export const dynamic = 'force-dynamic';

export default async function BatchesPage() {
  const snap = await adminDb.collection('orders').where('status', '==', 'paid').get();
  const members = await adminDb.collection('members').get();
  const contact = new Map(members.docs.map((m) => [m.id, m.data()]));

  return (
    <table>
      <thead>
        <tr><th>Member</th><th>Phone</th><th>Day</th><th>Loaves</th></tr>
      </thead>
      <tbody>
        {snap.docs.map((doc) => {
          const order = doc.data();
          const member = contact.get(order.memberId);
          return (
            <tr key={doc.id}>
              <td>{member?.name}</td>
              <td>{member?.phone}</td>
              <td>{order.day}</td>
              <td>{order.lines.reduce((n: number, l: { count: number }) => n + l.count, 0)}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
