import { useMutation, useQuery } from '@tanstack/react-query';
import { call, supabase } from '../lib/supabase';

const confettiColors = ['#f97316', '#22c55e', '#3b82f6'];
const randomColor = () => confettiColors[Math.floor(Math.random() * confettiColors.length)];

export default function Rewards() {
  const rewards = useQuery({
    queryKey: ['rewards'],
    queryFn: async () => (await supabase.from('rewards').select('*').order('cost')).data ?? [],
  });
  const claim = useMutation({
    mutationFn: (rewardId: string) => call<{ message: string }>('claim-reward', { rewardId }),
  });

  return (
    <div>
      <h1>Merch for your points</h1>
      {claim.data && <p style={{ background: randomColor() }}>{claim.data.message}</p>}
      {rewards.data?.map((r) => (
        <button key={r.id} onClick={() => claim.mutate(r.id)}>{r.title}: {r.cost} points</button>
      ))}
    </div>
  );
}
