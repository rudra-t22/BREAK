import { useParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import Markdown from 'react-markdown';
import { supabase, type Recipe } from '../lib/supabase';

export function RecipePage() {
  const { id } = useParams();
  const { data: recipe } = useQuery({
    queryKey: ['recipe', id],
    queryFn: async () => {
      const { data, error } = await supabase.from('recipes').select('*').eq('id', id).single();
      if (error) throw error;
      return data as Recipe;
    },
  });


  if (!recipe) return <p>Loading recipe...</p>;
  return (
    <article>
      {recipe.cover && <img src={recipe.cover} alt="" />}
      <h1>{recipe.title}</h1>
      <section>
        <Markdown>{recipe.body_md}</Markdown>
      </section>
    </article>
  );
}
