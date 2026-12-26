import { externalUrl } from "@/lib/safe-url";

type Profile = { displayName: string; username: string; website: string | null };

export function ProfileLinks({ profile }: { profile: Profile }) {
  const website = externalUrl(profile.website);
  return (
    <aside>
      <h2>{profile.displayName}</h2>
      <a href={`/u/${encodeURIComponent(profile.username)}`}>Profile</a>
      {website && <a href={website}>Website</a>}
    </aside>
  );
}
