export default async function Page({ params }) {
  const { id } = await params;
  const { data: event } = await supabase.from("events").select("*").eq("id", id).single();
  return <p>{event.name}</p>;
}
