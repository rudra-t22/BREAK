import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";

const isAdminRoute = createRouteMatcher(["/admin(.*)", "/api/admin(.*)"]);

export default clerkMiddleware(async (auth, request) => {
  if (isAdminRoute(request) && (await auth()).sessionClaims?.metadata?.role !== "admin") {
    return Response.redirect(new URL("/", request.url));
  }
});

export const config = {
  matcher: ["/((?!_next|[^?]*\\.(?:html?|css|js|png)).*)", "/(api|trpc)(.*)"],
};
