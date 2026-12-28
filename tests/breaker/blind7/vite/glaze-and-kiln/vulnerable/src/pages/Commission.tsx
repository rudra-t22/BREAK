import { FormEvent, useState } from 'react';
import { supabase } from '../lib/supabase';

export default function Commission() {
  const [sent, setSent] = useState(false);

  const submit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const { error } = await supabase.from('commission_requests').insert({
      name: form.get('name'),
      email: form.get('email'),
      phone: form.get('phone'),
      idea: form.get('idea'),
    });
    if (!error) setSent(true);
  };

  if (sent) return <p className="p-8">Thanks! We will write back within two days.</p>;

  return (
    <form onSubmit={submit} className="p-8 max-w-md space-y-3">
      <h1 className="text-2xl font-bold">Request a custom piece</h1>
      <input name="name" placeholder="Name" required />
      <input name="email" type="email" placeholder="Email" required />
      <input name="phone" placeholder="Phone" />
      <textarea name="idea" placeholder="What should we make?" required />
      <button>Send request</button>
    </form>
  );
}
