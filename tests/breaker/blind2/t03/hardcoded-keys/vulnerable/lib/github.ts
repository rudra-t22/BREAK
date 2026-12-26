const GITHUB_TOKEN = "ghp_FAKEfake0123456789";

export async function getStars(repo: string) {
  const res = await fetch(`https://api.github.com/repos/${repo}`, {
    headers: { Authorization: `token ${GITHUB_TOKEN}` },
    next: { revalidate: 3600 },
  });
  const data = await res.json();
  return data.stargazers_count as number;
}
