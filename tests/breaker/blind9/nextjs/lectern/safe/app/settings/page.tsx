import { prisma } from '@/data/prisma';
import { learnerId } from '@/data/learner';
import { saveSettings } from './actions';

export default async function Settings() {
  const me = await prisma.user.findUniqueOrThrow({ where: { id: await learnerId() } });
  return (
    <form action={saveSettings}>
      <input name="name" defaultValue={me.name ?? ''} />
      <textarea name="bio" defaultValue={me.bio} />
      <button>Save</button>
    </form>
  );
}
