"use server";
export async function bookSeats(eventId: string, seatCount: number) {
  const supabase = await createClient();
  await supabase.from("bookings").insert({ event_id: eventId, seats: seatCount });
}
