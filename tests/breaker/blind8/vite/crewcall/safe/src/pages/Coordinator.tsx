import { useQuery } from '@tanstack/react-query';
import { call } from '../lib/supabase';

type Volunteer = { id: string; name: string; phone: string; shirt_size: string; points: number };

export default function Coordinator() {
  const { data, isLoading, error } = useQuery({
    queryKey: ['all-volunteers'],
    queryFn: () => call<Volunteer[]>('admin-volunteers'),
  });

  if (isLoading) return <p>Loading volunteers...</p>;
  if (error) return <p>You cannot see this list.</p>;

  return (
    <table>
      <thead><tr><th>Name</th><th>Phone</th><th>Shirt</th><th>Points</th></tr></thead>
      <tbody>
        {data?.map((v) => (
          <tr key={v.id}><td>{v.name}</td><td>{v.phone}</td><td>{v.shirt_size}</td><td>{v.points}</td></tr>
        ))}
      </tbody>
    </table>
  );
}
