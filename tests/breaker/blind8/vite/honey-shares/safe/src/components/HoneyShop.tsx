import { useEffect, useState } from 'react';
import { supabase, type Batch } from '../lib/supabase';
import { loadClubStats } from '../lib/clubStats';

export default function HoneyShop() {
  const [batches, setBatches] = useState<Batch[]>([]);
  const [jars, setJars] = useState<Record<string, number>>({});
  const [stats, setStats] = useState({ orders: 0, jars: 0 });
  const [message, setMessage] = useState('');

  useEffect(() => {
    supabase.from('honey_batches').select('*').then(({ data }) => setBatches(data ?? []));
    loadClubStats().then(setStats);
  }, []);

  const reserve = async (batchId: string) => {
    const { error } = await supabase.functions.invoke('reserve-jars', {
      body: { batchId, jars: jars[batchId] ?? 1 },
    });
    setMessage(error ? 'Something went wrong' : 'Your jars are waiting for you!');
  };

  return (
    <div>
      <p className="text-sm">{stats.jars} jars reserved in {stats.orders} orders so far</p>
      {message && <p className="rounded bg-green-50 p-2">{message}</p>}
      {batches.map((b) => (
        <div key={b.id} className="flex items-center justify-between border-b py-3">
          <div>
            <h3 className="font-semibold">{b.label}</h3>
            <p>{b.description}</p>
          </div>
          <input
            type="number"
            min={1}
            value={jars[b.id] ?? 1}
            onChange={(e) => setJars({ ...jars, [b.id]: Number(e.target.value) })}
          />
          <button onClick={() => reserve(b.id)}>Reserve for {(b.price_cents / 100).toFixed(2)}</button>
        </div>
      ))}
    </div>
  );
}
