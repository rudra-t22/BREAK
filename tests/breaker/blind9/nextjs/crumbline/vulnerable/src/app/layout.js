import { CartProvider } from '@/components/CartContext';

export const metadata = { title: 'Crumbline Bakery' };

export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body>
        <CartProvider>{children}</CartProvider>
      </body>
    </html>
  );
}
