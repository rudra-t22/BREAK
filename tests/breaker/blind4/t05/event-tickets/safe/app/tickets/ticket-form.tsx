import { buyTickets } from "./actions";

export function TicketForm({ eventId }: { eventId: number }) {
  return (
    <form action={buyTickets}>
      <input type="hidden" name="eventId" value={eventId} />
      <input type="number" name="tickets" min={1} max={10} defaultValue={1} />
      <button type="submit">Buy</button>
    </form>
  );
}
