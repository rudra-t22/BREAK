import { redirect } from 'next/navigation';
import { db } from '~/db/client';
import { tickets } from '~/db/schema';
import { getViewer } from '~/lib/viewer';

export default function NewTicket() {
  async function open(data: FormData) {
    'use server';
    const viewer = await getViewer();
    if (!viewer) redirect('/sign-in');
    await db.insert(tickets).values({
      ownerId: viewer.uid,
      subject: String(data.get('subject')).slice(0, 140),
      body: String(data.get('body')).slice(0, 5000),
    });
    redirect('/');
  }

  return (
    <form action={open}>
      <input name="subject" required />
      <textarea name="body" required />
      <button>Open ticket</button>
    </form>
  );
}
