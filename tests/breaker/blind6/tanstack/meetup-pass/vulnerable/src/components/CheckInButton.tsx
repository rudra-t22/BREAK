import { staffClient } from "@/lib/staff-client";

export function CheckInButton({ registrationId }: { registrationId: string }) {
  return (
    <button
      onClick={() =>
        staffClient.from("registrations").update({ checked_in: true }).eq("id", registrationId)
      }
    >
      Check in
    </button>
  );
}
