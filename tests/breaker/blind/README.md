# Blind cases

Written from the threat descriptions alone, before the Breaker saw any rule. They measure
precision and recall: `python tests/core/score.py tests/breaker/blind`.
Every value is made up. A line is "vulnerable" if the bug is real, whether or not a
scanner could be expected to find it. Paths in brackets are inside `vulnerable/` or `safe/`.

Every t09 and t11 repo has a `.gitignore` that covers env files, so that t13 has nothing
to say about them.

## t09: guessable login codes
Vulnerable: `Math.random()` is predictable, and fewer than 6 digits can be guessed even
if the source is secure. The expected line is where the random value is made.

| Case | Vulnerable | Safe |
|---|---|---|
| email-and-sms-codes | 6-digit email code, SMS OTP and signup verification code from `Math.random()` | the same codes from `crypto.randomInt` |
| otp-helpers | OTP built in a loop; OTP from `Array.from`; backup codes; a `randomBetween` helper whose caller in another file makes a login code (the helper's line is expected) | the first three with `node:crypto`; the same helper, used only for a dice roll |
| reset-and-magic-links | reset token; magic link that hashes `Math.random()` (hashing adds no randomness); email token picked letter by letter | `randomBytes`, `randomUUID`, `randomInt` |
| session-ids | session id; hand-written UUID used as a session token; device session token | `randomBytes`, `crypto.randomUUID`; `Math.random()` for a toast's list key, which is not a secret |
| short-codes | secure source but only 4 or 5 digits: `randomInt` (twice), `getRandomValues`, nanoid `customAlphabet` | 8, 6 and 8 digits; `randomInt(1000, 5000)` as a delay |
| client-and-pins | code made in the browser; staff PIN; Auth.js `generateVerificationToken` | code checked by the server, next to a `statusCode`; `randomInt` in the Auth.js option |
| harmless-randomness | guest access code (the random greeting above it is fine) | confetti, skeleton width, retry delay, mock token counts, shuffle, random country code, map pins, OAuth `code` parameter |

`client-and-pins/vulnerable` also picks an avatar colour with `Math.random()`, which is fine.

## t11: XSS in usernames and other user text
Vulnerable: text that a user controls reaches an HTML sink without sanitizing or escaping.
The expected line is the sink.

| Case | Vulnerable | Safe |
|---|---|---|
| profile-page | display name, bio, and a username inside an HTML string | text children; DOMPurify |
| comments-and-posts | newlines turned into `<br />`; `marked` output (marked doesn't sanitize); a `createMarkup` helper; a username added after DOMPurify ran | text; DOMPurify after `marked`; `sanitize-html`; username added before DOMPurify runs |
| search-and-params | search query, highlighted name, `innerHTML` from a URL parameter, HTML response containing a URL parameter | text children, `textContent`, JSON response |
| dom-updates | `insertAdjacentHTML`, `innerHTML +=`, `innerHTML =`, `outerHTML`, `document.write` | `textContent`, `append`, constant or empty `innerHTML`, a number in `innerHTML`, reading `innerHTML` |
| other-sinks | `srcDoc` without `sandbox` (runs in the app's origin); JSON-LD, where `</script>` in a value ends the tag; Leaflet popup HTML; `createElement` | `sandbox=""`; `<` escaped in JSON-LD; `react-markdown`, which ignores raw HTML |
| weak-cleaning-and-constants | a regex that removes only `<script>` (`<img onerror>` still works); one unsanitized field beside a sanitized one | constant script, style, icon and footer; an `escapeHtml` helper; constant spinner; sanitized field |

`dom-updates/vulnerable` (constant heading) and `weak-cleaning-and-constants/vulnerable`
(sanitized `about`) also contain a harmless sink.

## t13: .env committed to Git
`untracked.txt` lists the files Git doesn't track.

| Case | Vulnerable | Safe |
|---|---|---|
| env-committed | `.env` is tracked and not ignored (2 lines) | untracked and ignored; empty `.env.example` |
| local-file-not-ignored | `.env.local` is untracked, but only `.env` is ignored | `.env*` |
| no-gitignore | untracked `.env` and no `.gitignore` | `**/.env` |
| tracked-before-ignored | `.env.production` is ignored but still tracked: only the file is wrong | untracked; `.env.example` with placeholders |
| monorepo | `apps/web/.env` is tracked, and `/.env` covers only the root (2 lines) | ignored by `apps/web/.gitignore` |
| re-included | `!.env.staging` undoes the ignore rule, and the file is tracked (2 lines) | only `.env.template` is re-included |
| commented-out-rule | `# .env` is a comment, and `.env` is tracked (2 lines) | `*.env` also matches `.env`; `.env.sample` with placeholders |
| secrets-in-example | `.env.example` holds a non-local database password and a JWT secret; the ignore rules are fine | empty example file; `.envrc` without secrets |

## Left out as debatable
Temporary passwords, invite and coupon codes, and upload file names from `Math.random()`;
missing rate limits; `javascript:` links (React 19 blocks them); syntax highlighter output;
tracked env files that hold only public settings; repos with no env file and no ignore rule.
