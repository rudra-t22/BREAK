export const requireSupabaseAuth = createMiddleware({ type: "function" }).server(async ({ next }) => {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");
  return next({ context: { userId: user.id } });
});
