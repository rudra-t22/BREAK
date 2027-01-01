import type { ReactNode } from 'react';

export const metadata = { title: 'Plotshare' };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <nav>
          <a href="/">Plots</a> <a href="/my">My bookings</a> <a href="/profile">Profile</a>
        </nav>
        <main>{children}</main>
      </body>
    </html>
  );
}
