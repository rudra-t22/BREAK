import { finishOnboarding } from "./actions";

export default function Onboarding() {
  return (
    <form action={finishOnboarding}>
      <h1>Welcome to the studio!</h1>
      <label>
        Your name <input name="name" required />
      </label>
      <label>
        I am a
        <select name="role" defaultValue="MEMBER">
          <option value="MEMBER">Member</option>
          <option value="TRAINER">Trainer</option>
        </select>
      </label>
      <button>Continue</button>
    </form>
  );
}
