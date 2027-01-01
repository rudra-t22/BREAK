import { adminDatabase } from '@/services/database';
import MenuItem from '@/components/MenuItem';
import CartPanel from '@/components/CartPanel';

export const dynamic = 'force-dynamic';

export default async function Menu() {
  const { data: breads } = await adminDatabase().from('breads').select('id, name, price_cents').eq('on_menu', true);

  return (
    <main>
      <h1>Order for Saturday</h1>
      {(breads ?? []).map((bread) => (
        <MenuItem key={bread.id} bread={bread} />
      ))}
      <CartPanel />
      <a href="/cakes">Ask about a custom cake</a>
    </main>
  );
}
