import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import ProfilePage from "../app/t11-profile/page";

test("the profile page shows the username", async () => {
  const html = renderToStaticMarkup(await ProfilePage());
  expect(html).toContain('<h1 class="profile-name">alex</h1>');
});
