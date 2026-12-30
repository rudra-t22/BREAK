import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";

const isOpen = createRouteMatcher(["/", "/sign-in(.*)", "/sign-up(.*)"]);

export default clerkMiddleware(async (auth, req) => {
  if (!isOpen(req)) await auth.protect();
});

export const config = {
  matcher: ["/((?!_next|.*\\.(?:css|js|png|jpg|svg|ico)$).*)", "/(api|trpc)(.*)"],
};
