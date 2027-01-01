import { supabaseForRequest } from '@/utils/supabase/server';
import { memberOrLogin } from '@/utils/member';

export default async function MyBookings() {
  await memberOrLogin();
  const { data: bookings } = await supabaseForRequest()
    .from('plot_bookings')
    .select('id, season, note, photo_path, garden_plots(label)');

  return (
    <section>
      <h1>My bookings</h1>
      {bookings?.map((booking: any) => (
        <article key={booking.id}>
          <h2>{booking.garden_plots?.label}</h2>
          <p>{booking.season}</p>
          <p>{booking.note}</p>
          <form action={`/api/bookings/${booking.id}/photo`} method="post" encType="multipart/form-data">
            <input type="file" name="photo" />
            <button>Upload photo</button>
          </form>
        </article>
      ))}
    </section>
  );
}
