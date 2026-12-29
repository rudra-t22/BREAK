import { notFound } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { OwnerTools } from "./owner-tools";

export default async function ListingPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const supabase = await createClient();
  const { data: { user } } = await supabase.auth.getUser();
  const { data: listing } = await supabase
    .from("listings")
    .select("*, profiles(nickname, town)")
    .eq("id", id)
    .single();
  if (!listing) notFound();

  const photo = listing.photo_path
    ? supabase.storage.from("plant-photos").getPublicUrl(listing.photo_path).data.publicUrl
    : null;

  return (
    <article>
      <h1>{listing.title}</h1>
      <p>Offered by {listing.profiles.nickname} from {listing.profiles.town}</p>
      {photo && <img src={photo} alt={listing.title} width={400} />}
      <div className="description" style={{ whiteSpace: "pre-wrap" }}>{listing.description}</div>
      {user?.id === listing.owner_id && <OwnerTools listingId={listing.id} />}
    </article>
  );
}
