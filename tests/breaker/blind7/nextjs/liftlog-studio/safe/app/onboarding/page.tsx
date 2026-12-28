import { finishOnboarding } from "./actions";

export default function Onboarding() {
  return (
    <form action={finishOnboarding}>
      <h1>Welcome to the studio!</h1>
      <label>
        Your name <input name="name" required />
      </label>
      <p>Are you a trainer? Ask the front desk to switch your account.</p>
      <button>Continue</button>
    </form>
  );
}
