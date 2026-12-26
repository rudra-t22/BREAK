export function SetupGuide() {
  return (
    <section>
      <h2>Set up Stripe</h2>
      <p>Add these two lines to your server environment:</p>
      <pre>
        {`STRIPE_SECRET_KEY=sk_live_xxxxxxxxxxxxxxxx
STRIPE_WEBHOOK_SECRET=whsec_xxxxxxxxxxxxxxxx`}
      </pre>
    </section>
  );
}
