import { supabaseForRequest } from '@/utils/supabase/server';

export default async function PlotList() {
  const { data: plots } = await supabaseForRequest()
    .from('garden_plots')
    .select('id, label, size_m2, sun')
    .order('label');

  return (
    <ul>
      {plots?.map((plot) => (
        <li key={plot.id}>
          {plot.label}, {plot.size_m2} m2, {plot.sun}
        </li>
      ))}
    </ul>
  );
}
