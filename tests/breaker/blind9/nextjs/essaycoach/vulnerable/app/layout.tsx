import { ClerkProvider, UserButton } from '@clerk/nextjs';
import type { ReactNode } from 'react';

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <ClerkProvider>
      <html lang="en">
        <body>
          <UserButton />
          {children}
        </body>
      </html>
    </ClerkProvider>
  );
}
