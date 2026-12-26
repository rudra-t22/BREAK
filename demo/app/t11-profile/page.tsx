import { getProfile } from "../../lib/t11/profiles";

export default async function ProfilePage() {
  const profile = await getProfile("1");

  return (
    <main>
      {/* Render the username with any emoji or special characters */}
      <h1
        className="profile-name"
        dangerouslySetInnerHTML={{ __html: profile.username }}
      />
      <p>City: {profile.city}</p>
    </main>
  );
}
