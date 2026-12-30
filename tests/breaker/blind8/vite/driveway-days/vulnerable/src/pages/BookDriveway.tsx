import { useEffect, useState } from 'react';
import { differenceInCalendarDays } from 'date-fns';
import { useParams } from 'react-router-dom';
import { supabase } from '../lib/supabase';

type Driveway = { id: number; street: string; day_rate_cents: number };

export function BookDriveway() {
  const { id } = useParams();
  const [driveway, setDriveway] = useState<Driveway | null>(null);
  const [startsOn, setStartsOn] = useState('');
  const [endsOn, setEndsOn] = useState('');

  useEffect(() => {
    supabase.from('driveways').select('id, street, day_rate_cents').eq('id', id).single()
      .then(({ data }) => setDriveway(data));
  }, [id]);

  if (!driveway) return <p>Loading...</p>;
  const days = startsOn && endsOn ? differenceInCalendarDays(new Date(endsOn), new Date(startsOn)) : 0;
  const totalCents = days * driveway.day_rate_cents;

  async function book() {
    const { data } = await supabase.functions.invoke('create-booking', {
      body: { drivewayId: driveway!.id, startsOn, endsOn, totalCents },
    });
    if (data?.url) window.location.href = data.url;
  }

  return (
    <section>
      <h1>{driveway.street}</h1>
      <input type="date" value={startsOn} onChange={(e) => setStartsOn(e.target.value)} />
      <input type="date" value={endsOn} onChange={(e) => setEndsOn(e.target.value)} />
      <p>Total: {(totalCents / 100).toFixed(2)} EUR</p>
      <button disabled={days < 1} onClick={book}>Book and pay</button>
    </section>
  );
}
