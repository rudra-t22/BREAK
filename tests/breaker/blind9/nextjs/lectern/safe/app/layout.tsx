import type { ReactNode } from 'react';
import Link from 'next/link';

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Link href="/">Courses</Link> <Link href="/settings">Settings</Link>
        {children}
      </body>
    </html>
  );
}
