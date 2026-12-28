import { useEffect, useState } from 'react';
import { supabase } from '../lib/supabase';

export function Settings({ userId }: { userId: string }) {
  const [displayName, setDisplayName] = useState('');
  const [diet, setDiet] = useState('none');
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    supabase.from('profiles').select('display_name, diet').eq('id', userId).single().then(({ data }) => {
      if (!data) return;
      setDisplayName(data.display_name ?? '');
      setDiet(data.diet);
    });
  }, [userId]);

  const save = async () => {
    const { error } = await supabase
      .from('profiles')
      .update({ display_name: displayName, diet })
      .eq('id', userId);
    setSaved(!error);
  };

  return (
    <form onSubmit={(e) => { e.preventDefault(); save(); }}>
      <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
      <select value={diet} onChange={(e) => setDiet(e.target.value)}>
        <option value="none">No diet</option>
        <option value="vegetarian">Vegetarian</option>
        <option value="vegan">Vegan</option>
      </select>
      <button>Save</button>
      {saved && <span>Saved</span>}
    </form>
  );
}
