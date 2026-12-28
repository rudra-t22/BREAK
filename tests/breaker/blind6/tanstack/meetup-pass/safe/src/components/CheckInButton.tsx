import { supabase } from "@/integrations/supabase/client";

export function CheckInButton({ registrationId }: { registrationId: string }) {
  return (
    <button
      onClick={() =>
        supabase.from("registrations").update({ checked_in: true }).eq("id", registrationId)
      }
    >
      Check in
    </button>
  );
}
