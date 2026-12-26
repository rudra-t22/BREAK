export default function Home() {
  return (
    <main>
      <h1>BREAK demo</h1>
      <p>This app is vulnerable on purpose. Never deploy it.</p>
      <ul>
        <li><a href="/t01-shop/admin">Admin page (threat 1)</a>, <a href="/t01-shop/fixed/admin">fixed by hand</a></li>
        <li><a href="/t02-orders">Orders (threat 2)</a>, <a href="/t02-orders/fixed">fixed by hand</a></li>
        <li><a href="/t03-ai-chat">AI chat (threat 3)</a>, <a href="/t03-ai-chat/fixed">fixed by hand</a></li>
        <li><a href="/t04-checkout">Checkout (threat 4)</a>, <a href="/t04-checkout/fixed">fixed by hand</a></li>
        <li><a href="/t05-quantity">Quantity (threat 5)</a>, <a href="/t05-quantity/fixed">fixed by hand</a></li>
        <li><a href="/t06-payment">Payment (threat 6)</a>, <a href="/t06-payment/fixed">fixed by hand</a></li>
        <li><a href="/t07-gift-card">Gift card (threat 7)</a>, <a href="/t07-gift-card/fixed">fixed by hand</a></li>
        <li><a href="/t08-signup">Sign up (threat 8)</a>, <a href="/t08-signup/fixed">fixed by hand</a></li>
        <li><a href="/t09-login-code">Login codes (threat 9)</a></li>
        <li><a href="/t12-avatar">Avatar upload (threat 12)</a>, <a href="/t12-avatar/fixed">fixed by hand</a></li>
        <li><a href="/t14-notes">Public database (threat 14)</a></li>
        <li><a href="/t13-env-file">Committed .env (threat 13)</a></li>
        <li><a href="/t10-shop-assistant">Shop assistant (threat 10)</a>, <a href="/t10-shop-assistant/fixed">fixed by hand</a></li>
        <li><a href="/t11-profile">Profile (threat 11)</a></li>
      </ul>
    </main>
  );
}
