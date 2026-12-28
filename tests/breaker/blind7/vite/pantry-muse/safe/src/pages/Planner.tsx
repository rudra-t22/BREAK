import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { supabase } from '../lib/supabase';
import { drawCover, type MealKind } from '../lib/coverArt';

export function Planner() {
  const navigate = useNavigate();
  const [ingredients, setIngredients] = useState('');
  const [style, setStyle] = useState('quick weeknight dinners');
  const [kind, setKind] = useState<MealKind>('dinner');
  const [status, setStatus] = useState<string | null>(null);

  async function handleGenerate() {
    setStatus('Thinking about dinner...');
    const { data, error } = await supabase.functions.invoke('suggest-meal', {
      body: { ingredients, style },
    });
    if (error) return setStatus('The kitchen is busy, try again.');

    setStatus('Painting the cover...');
    const cover = await drawCover(kind);
    const { data: auth } = await supabase.auth.getUser();
    const { data: recipe } = await supabase
      .from('recipes')
      .insert({ author_id: auth.user!.id, title: data.title, body_md: data.body, cover })
      .select('id')
      .single();
    navigate(`/recipes/${recipe!.id}`);
  }

  return (
    <main className="planner">
      <h1>What is in your pantry?</h1>
      <textarea value={ingredients} onChange={(e) => setIngredients(e.target.value)} />
      <label>
        Cooking style
        <select value={style} onChange={(e) => setStyle(e.target.value)}>
          <option>quick weeknight dinners</option>
          <option>slow weekend cooking</option>
          <option>baking</option>
          <option>one-pot meals</option>
        </select>
      </label>
      <select value={kind} onChange={(e) => setKind(e.target.value as MealKind)}>
        <option value="breakfast">Breakfast</option>
        <option value="lunch">Lunch</option>
        <option value="dinner">Dinner</option>
      </select>
      <button onClick={handleGenerate} disabled={!ingredients}>Suggest a meal</button>
      {status && <p>{status}</p>}
    </main>
  );
}
