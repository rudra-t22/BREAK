import { askBarkeeper } from './firebase';

/** Asks for a hint about the question that is on screen. */
export async function askForHint(question: string): Promise<string> {
  const { data } = await askBarkeeper({ question });
  return data.hint;
}
