# xss-wordpress-title

**BREAK writes:** `<h1>{post.title}</h1>`

**Why that is wrong:** WordPress encodes titles as HTML, so visitors see `Don&#8217;t panic`.

**It should:** Offer no fix for a value from an outside API. The code alone can't show whether it is text or HTML.
