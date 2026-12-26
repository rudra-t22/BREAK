import type { GetServerSideProps } from "next";
import { ProfileLinks } from "@/components/profile-links";
import { getProfile } from "@/lib/profiles";

type Props = { profile: { displayName: string; website: string | null; bio: string } };

export const getServerSideProps: GetServerSideProps<Props> = async ({ params }) => {
  const profile = await getProfile(String(params?.username));
  return profile ? { props: { profile } } : { notFound: true };
};

export default function ProfilePage({ profile }: Props) {
  return (
    <main>
      <ProfileLinks profile={profile} />
      <p>{profile.bio}</p>
    </main>
  );
}
