import { useState, type FormEvent } from 'react';
import { call, supabase } from '../lib/supabase';

export default function Profile() {
  const [status, setStatus] = useState('');

  const save = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    await call('update-profile', Object.fromEntries(new FormData(e.currentTarget)));
    setStatus('Saved');
  };

  const join = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get('code'));
    const { error } = await supabase.rpc('join_crew', { invite_code: code });
    setStatus(error ? 'That code does not work' : 'Welcome to the crew');
  };

  return (
    <>
      <form onSubmit={save}>
        <input name="name" placeholder="Name" />
        <input name="phone" placeholder="Phone" />
        <select name="shirt_size"><option>S</option><option>M</option><option>L</option></select>
        <button>Save</button>
      </form>
      <form onSubmit={join}>
        <input name="code" placeholder="Crew code" />
        <button>Join</button>
      </form>
      <p>{status}</p>
    </>
  );
}
