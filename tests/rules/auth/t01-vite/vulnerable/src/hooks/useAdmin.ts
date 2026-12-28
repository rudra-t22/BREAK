import { supabase } from "@/integrations/supabase/client";

export function useAdmin() {
  const { user } = useAuth();
  const { data } = useQuery({
    queryKey: ["role", user?.id],
    queryFn: () => supabase.from("user_roles").select("role").eq("user_id", user.id).single(),
  });
  return { isAdmin: data?.data?.role === "admin" };
}
