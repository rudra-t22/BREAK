# xss-constant-list-with-tags

**BREAK writes:** `<p>{feature.text}</p>`

**Why that is wrong:** The texts are constants in the same file and contain `<strong>` and `<em>`. The page was safe; after the fix visitors see the tags.

**It should:** Offer no fix when the value is a `.map()` item or a property whose source is not known to be plain text.
