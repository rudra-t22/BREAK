import { requireWriter } from '@/lib/writer';
import { redeemPromo } from '../actions';
import ProfileForm from '@/components/ProfileForm';

export default async function Profile() {
  const writer = await requireWriter();
  return (
    <main>
      <ProfileForm nickname={writer.nickname} goal={writer.goal} />
      <form action={redeemPromo}>
        <input name="code" placeholder="Promo code" />
        <button>Redeem</button>
      </form>
    </main>
  );
}
