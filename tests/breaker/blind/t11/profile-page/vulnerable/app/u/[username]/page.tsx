import { notFound } from "next/navigation";
import { createClient } from "@/lib/supabase/server";

export default async function ProfilePage({ params }: { params: Promise<{ username: string }> }) {
  const { username } = await params;
  const supabase = await createClient();
  const { data: profile } = await supabase
    .from("profiles")
    .select("username, display_name, bio")
    .eq("username", username)
    .single();

  if (!profile) notFound();

  return (
    <main>
      <h1 dangerouslySetInnerHTML={{ __html: profile.display_name }} />
      <p>@{profile.username}</p>
      <div
        className="prose mt-4"
        dangerouslySetInnerHTML={{ __html: profile.bio ?? "" }}
      />
    </main>
  );
}
