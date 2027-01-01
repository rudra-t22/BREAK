import { NextRequest, NextResponse } from 'next/server';
import { unseal } from '~/lib/token';

export async function middleware(request: NextRequest) {
  const viewer = await unseal(request.cookies.get('dm_session')?.value);
  if (viewer?.level !== 'support') {
    return NextResponse.redirect(new URL('/sign-in', request.url));
  }
  return NextResponse.next();
}

export const config = { matcher: ['/staff/:path*'] };
