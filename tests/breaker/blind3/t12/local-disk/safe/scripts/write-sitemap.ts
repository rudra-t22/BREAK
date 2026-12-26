import { writeFile } from "node:fs/promises";

const pages = ["", "pricing", "about", "blog"];

async function main() {
  const urls = pages.map((page) => `<url><loc>https://acme.test/${page}</loc></url>`).join("");
  await writeFile("public/sitemap.xml", `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${urls}</urlset>`);
}

main();
