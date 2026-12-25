export type Profile = { username: string; city: string };

// Stands in for the database table, so the demo runs without an account anywhere.
const profiles = new Map<string, Profile>([["1", { username: "alex", city: "Lisbon" }]]);

export async function getProfile(id: string): Promise<Profile> {
  return profiles.get(id) ?? { username: "Unknown user", city: "" };
}

// Stores exactly what the user typed, as most apps do.
export async function updateUsername(id: string, username: string) {
  profiles.set(id, { ...(await getProfile(id)), username });
}
