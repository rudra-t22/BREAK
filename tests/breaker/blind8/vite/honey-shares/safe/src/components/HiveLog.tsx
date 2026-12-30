import { useEffect, useState } from 'react';
import DOMPurify from 'dompurify';
import { Crown } from 'lucide-react';
import { supabase, type Inspection } from '../lib/supabase';

export default function HiveLog({ hiveId, userId }: { hiveId: string; userId: string }) {
  const [entries, setEntries] = useState<Inspection[]>([]);
  const [notes, setNotes] = useState('');

  const load = async () => {
    const { data } = await supabase
      .from('inspections')
      .select('*')
      .eq('hive_id', hiveId)
      .order('created_at', { ascending: false });
    setEntries(data ?? []);
  };

  useEffect(() => {
    load();
  }, [hiveId]);

  const save = async () => {
    await supabase.from('inspections').insert({ hive_id: hiveId, keeper_id: userId, notes });
    setNotes('');
    load();
  };

  return (
    <section className="space-y-4">
      <textarea
        className="w-full rounded border p-2"
        placeholder="What did you see? You can use <b>bold</b> and lists."
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
      />
      <button onClick={save} className="rounded bg-amber-500 px-4 py-2 text-white">Save</button>
      {entries.map((entry) => (
        <article key={entry.id} className="rounded bg-white p-4 shadow">
          <p className="text-sm text-gray-500">
            {new Date(entry.created_at).toLocaleDateString()} {entry.queen_seen && <Crown size={14} />}
          </p>
          <div className="prose" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(entry.notes) }} />
        </article>
      ))}
    </section>
  );
}
