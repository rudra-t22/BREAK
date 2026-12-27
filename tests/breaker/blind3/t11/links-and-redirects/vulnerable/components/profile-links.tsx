type Profile = { displayName: string; website: string | null };

export function ProfileLinks({ profile }: { profile: Profile }) {
  return (
    <aside>
      <h2>{profile.displayName}</h2>
      {profile.website && (
        <a
          href={profile.website}
          target="_self"
          rel="nofollow"
        >
          Website
        </a>
      )}
    </aside>
  );
}
