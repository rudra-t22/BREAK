import { redirect } from 'next/navigation';
import { serviceDb } from '@/utils/supabase/service';

export default function WaitingListPage() {
  async function join(form: FormData) {
    'use server';
    const full_name = String(form.get('full_name') ?? '').slice(0, 100);
    const email = String(form.get('email') ?? '').slice(0, 200);
    if (!full_name || !email.includes('@')) return;
    await serviceDb().from('waiting_list').insert({ full_name, email });
    redirect('/');
  }

  return (
    <form action={join}>
      <input name="full_name" placeholder="Your name" />
      <input name="email" type="email" placeholder="Email" />
      <button>Join the waiting list</button>
    </form>
  );
}
