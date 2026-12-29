import { createFileRoute } from "@tanstack/react-router";
import { useServerFn } from "@tanstack/react-start";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { cancelReservation, listMyReservations } from "@/lib/reservations.functions";

export const Route = createFileRoute("/_authenticated/reservations")({
  head: () => ({ meta: [{ title: "My reservations - Borrow Shed" }] }),
  component: ReservationsPage,
});

function ReservationsPage() {
  const queryClient = useQueryClient();
  const load = useServerFn(listMyReservations);
  const cancel = useServerFn(cancelReservation);
  const { data: rows = [] } = useQuery({ queryKey: ["reservations"], queryFn: () => load() });

  const remove = useMutation({
    mutationFn: (reservationId: string) => cancel({ data: { reservationId } }),
    onSuccess: () => {
      toast.success("Reservation cancelled");
      queryClient.invalidateQueries({ queryKey: ["reservations"] });
    },
  });

  return (
    <ul className="space-y-3">
      {rows.map((r: any) => (
        <li key={r.id} className="flex justify-between rounded border p-4">
          <span>{r.tools.name}, {r.days} days from {r.starts_on}</span>
          <span>${r.amount_due}</span>
          <button onClick={() => remove.mutate(r.id)}>Cancel</button>
        </li>
      ))}
    </ul>
  );
}
