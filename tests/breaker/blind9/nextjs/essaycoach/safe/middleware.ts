import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';

const isOpenRoute = createRouteMatcher(['/', '/sign-in(.*)', '/sign-up(.*)', '/tips']);

export default clerkMiddleware((auth, request) => {
  if (!isOpenRoute(request)) auth().protect();
});

export const config = { matcher: ['/((?!_next|.*\\..*).*)', '/(api)(.*)'] };
