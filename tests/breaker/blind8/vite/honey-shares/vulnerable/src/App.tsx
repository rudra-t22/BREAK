import { useEffect, useState } from 'react';
import type { User } from '@supabase/supabase-js';
import { supabase } from './lib/supabase';
import HiveLog from './components/HiveLog';
import HoneyShop from './components/HoneyShop';

const hexPattern = '<svg width="40" height="40"><path d="M20 2 36 11v18L20 38 4 29V11z" fill="#fbbf24"/></svg>';

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [hives, setHives] = useState<{ id: string; name: string }[]>([]);
  const [hiveId, setHiveId] = useState('');

  useEffect(() => {
    supabase.auth.getUser().then(({ data }) => setUser(data.user));
    supabase.from('hives').select('id, name').then(({ data }) => setHives(data ?? []));
  }, []);

  return (
    <main className="mx-auto max-w-3xl p-6">
      <span dangerouslySetInnerHTML={{ __html: hexPattern }} />
      <h1 className="text-3xl font-bold">Honey Shares</h1>
      <HoneyShop />
      <select value={hiveId} onChange={(e) => setHiveId(e.target.value)}>
        <option value="">Pick a hive</option>
        {hives.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
      </select>
      {user && hiveId && <HiveLog hiveId={hiveId} userId={user.id} />}
    </main>
  );
}
