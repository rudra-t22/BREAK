import { adminDatabase } from '@/services/database';

export default async function Thanks({ searchParams }) {
  if (searchParams.order) {
    await adminDatabase().from('orders').update({ status: 'paid' }).eq('id', searchParams.order);
  }
  return (
    <main>
      <h1>Thank you</h1>
      <p>Your bread will be ready on Saturday.</p>
    </main>
  );
}
