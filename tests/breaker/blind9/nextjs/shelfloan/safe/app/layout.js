export const metadata = { title: 'Shelfloan' };

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>
        <header>
          <a href="/">Catalogue</a> | <a href="/loans">My loans</a> | <a href="/account">Account</a>
        </header>
        {children}
      </body>
    </html>
  );
}
