import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";

const isAdminRoute = createRouteMatcher(["/admin(.*)"]);

export default clerkMiddleware(async (auth, req) => {
  if (isAdminRoute(req)) await auth.protect({ role: "org:admin" });
});

export const config = {
  matcher: ["/((?!_next|[^?]*\\.(?:html?|css|js|png|jpg|svg|ico)).*)", "/(api|trpc)(.*)"],
};
