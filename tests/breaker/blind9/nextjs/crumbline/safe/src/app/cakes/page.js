import { redirect } from 'next/navigation';
import { adminDatabase } from '@/services/database';

async function requestCake(formData) {
  'use server';
  const phone = String(formData.get('phone') || '').slice(0, 30);
  const idea = String(formData.get('idea') || '').slice(0, 1000);
  if (!phone || !idea) return;
  await adminDatabase().from('cake_requests').insert({ phone, idea });
  redirect('/');
}

export default function Cakes() {
  return (
    <form action={requestCake}>
      <input name="phone" placeholder="Phone" required />
      <textarea name="idea" placeholder="Describe the cake" required />
      <button>Send</button>
    </form>
  );
}
