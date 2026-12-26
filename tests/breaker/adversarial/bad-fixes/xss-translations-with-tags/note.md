# xss-translations-with-tags

**BREAK writes:** `<h1 className="text-5xl">{dict.hero.title}</h1>`

**Why that is wrong:** The translation file has `<em>` in this text, so visitors see the tags. The page was safe.

**It should:** Offer no fix when the value comes from an imported file.
