---
name: web-cache-deception
description: Web cache deception testing covering cache-rule and URL-parser discrepancies, path mapping, delimiter and normalization bugs, authenticated HTML/API caching, CSPT chains, SameSite delivery constraints, and validation
---

# Web Cache Deception

Web cache deception (WCD) tricks a shared cache into storing a victim's sensitive dynamic response under a URL the attacker can later fetch. It requires a cache rule that stores a response plus a disagreement between the cache and origin about URL path mapping, delimiters, or normalization. Unlike web cache poisoning—which stores attacker-controlled content for other users—deception stores another user's private content for the attacker.

## Safety Boundary

- Test only within explicitly authorized scope, using synthetic victim accounts and non-secret canary data. Never exfiltrate or retain real user data.
- Use unique, dedicated cache-buster keys for probes so test entries do not collide with production traffic. Purge test entries or wait for TTL expiry when authorized.
- Rate-limit delimiter, extension, and normalization sweeps; each probe reaches the origin and may create cache entries.
- Prefer minimal probes that prove the primitive over broad harvesting. Do not modify broadly shared entries without explicit approval.
- Pair with `http_request_smuggling` for desync-delivered deception, `browser_security` for SPA/CSPT flows, `semantic_confusion` for parser differentials, and `path_traversal_lfi_rfi` when path-escape semantics matter.

## Core Model

```text
victim request to attacker-crafted URL
  -> cache applies its rule (extension / directory prefix / filename / generic HTML or JSON)
  -> cache and origin interpret path differently
  -> origin returns victim-specific dynamic content
  -> cache stores the response under a key shared with the attacker
attacker fetches the same URL without victim credentials -> reads victim response
```

Requirements for cross-user exploitation:

1. Target endpoint returns sensitive dynamic content on `GET`, `HEAD`, or `OPTIONS`. Requests that alter state are generally not cached.
2. A cache rule stores the response—extension-based (`.css`, `.js`, `.ico`, `.exe`), directory-prefix (e.g., `/static`, `/assets`, `/share`), exact filename (`robots.txt`, `index.html`, `favicon.ico`), or a generic rule that caches authenticated HTML/JSON.
3. The cache and origin resolve the URL path differently: path mapping abstraction, delimiter handling, delimiter decoding, or dot-segment normalization.
4. The cache key omits credential dimensions (`Cookie`, `Authorization`, custom auth headers). If the cache varies on them, the attacker cannot reuse the victim's cache entry.

## Attack Surface

**Infrastructure**
- CDN or reverse-proxy cache in front of origin: Cloudflare, Akamai, Fastly, CloudFront, Varnish, Nginx, Azure Front Door
- Multi-layer caches (edge plus origin/application cache); behavior may differ per layer

**High-value endpoints**
- Account/profile/settings pages, dashboards, homepages, order/invoice pages
- Session JSON such as `/api/auth/session`; endpoints returning JWTs, CSRF tokens, emails, API keys, or bootstrapped SPA state
- Password reset, invite, verification, and admin pages
- SPA authenticated `fetch`/XHR flows that build API paths from user-controlled segments (CSPT chains)

**Cache-rule hints**
- Extensions: `.css`, `.js`, `.ico`, `.exe`, `.png`, `.jpg`, `.svg`, `.woff`, `.map`, `.avif`
- Directories: `/static`, `/assets`, `/scripts`, `/images`, `/media`, `/share`
- File names: `robots.txt`, `favicon.ico`, `index.html`

## Reconnaissance

### Detecting cached responses

Inspect response headers and replay behavior:

- `X-Cache`: `hit` (served from cache), `miss` (fetched from origin, often stored), `dynamic`, `refresh`
- CDN-specific equivalents: `CF-Cache-Status`, `X-Cache-Hits`, `X-Served-By`, `Via`
- `Cache-Control`: `public` with `max-age > 0` suggests cacheability, but the cache may override it or enforce `private`/`no-store`
- `Age`: seconds the object has spent in cache
- `Vary`: headers treated as part of the cache key
- A large drop in response time usually indicates a cache hit

Add a unique cache-buster query parameter to every probe (e.g., `?cb=<random>`) because path and query are typically part of the cache key. Confirm a miss-to-hit transition by replaying the same URL.

Inspect response bodies—not only rendered pages—for embedded secrets such as JWTs, CSRF tokens, account emails, API keys, or inline bootstrapped session objects.

### Detecting origin path handling

**Path mapping abstraction**
- Append an arbitrary segment to the sensitive endpoint: `/api/orders/123` -> `/api/orders/123/foo`.
- If the response still returns the same sensitive data, the origin maps the endpoint abstractly and ignores the trailing segment.
- Append a static extension: `/api/orders/123/foo.js`. If the response is now cached, the cache honors the full path and has an extension cache rule.

**Delimiter handling**
- Choose an endpoint that does not redirect. Establish baselines for `/list`, `/listaaa`, and `/list<delimiter>aaa`.
- If `/listaaa` matches the original `/list` response, the server may be redirecting or canonicalizing; pick another endpoint.
- If `/list;aaa` matches `/list`, `;` is an origin delimiter. If it matches `/listaaa`, it is not.
- Common framework-specific delimiters: Java Spring uses `;` for matrix variables; Ruby on Rails uses `.` as a format delimiter (e.g., `/profile.ico` may fall back to the HTML formatter); OpenLiteSpeed treats encoded `%00` as a delimiter.
- To find unknown delimiters, test the full ASCII/URL delimiter set with an automated tool (Burp Intruder/ffuf) and disable payload character encoding. Then append an extension to confirmed delimiters: `/list;aaa.js`.

**Delimiter decoding**
- Test encoded delimiters and non-printable characters: `%23`, `%3f`, `%2f`, `%3b`, `%00`, `%0A`, `%09`.
- Either side may decode at a different stage. Examples:
  - `/profile%23wcd.css`: origin decodes `%23` to `#` and truncates to `/profile`; cache does not decode and stores by `.css`.
  - `/myaccount%3fwcd.css`: cache applies the `.css` rule, then decodes `%3f` to `?` before forwarding; origin sees `/myaccount?wcd.css` and treats `?` as a delimiter.

**Normalization (dot-segments and encoded slashes)**
- Origin normalization: send a non-cacheable request (e.g., `POST`) to `/profile` versus `/aaa/..%2fprofile`. Start by encoding only the second slash, then try encoding the full sequence or encoding dots. Matching responses mean the origin decodes and resolves dot-segments.
- Cache normalization: start from a known cached static path such as `/assets/js/stockCheck.js`.
  - `/aaa/..%2fassets/js/stockCheck.js`: if no longer cached, the cache is not normalizing before applying a prefix rule; if still cached, it may normalize to `/assets/js/stockCheck.js`.
  - `/assets/..%2fjs/stockCheck.js`: if no longer cached, the cache resolves the dot-segment to `/js/stockCheck.js`; if still cached, it likely does not decode/resolve it.
  - Confirm a directory-prefix rule by replacing the path after the prefix with an arbitrary string (`/assets/aaa`). If still cached, the rule is prefix-based. Note that `404` responses are not always cached, so a miss does not definitively rule out a directory rule.
- Browser caveat: victims' browsers resolve raw dot-segments before sending. Exploit payloads must encode at least the slash (or the entire sequence) so the traversal survives to the cache.

## Key Vulnerabilities

### Static extension cache rules

**Path mapping discrepancy**
- Origin uses abstract/REST-like mapping; cache uses traditional path/extension mapping.
- Cache: `/user/123/profile/wcd.css`; origin: `/user/123/profile` (ignores the trailing segment and returns profile data).
- Additional payload shapes:
  - `/profile.php/nonexistent.css`
  - `/profile.php/.js`
  - `/profile.php/.css`
  - `/profile.php/test.js`
  - `/profile.php/../test.js`
  - `/profile.php/%2e%2e/test.js`
- Try a range of extensions (including lesser-used `.avif`) because cache rules differ per environment.

**Delimiter discrepancy**
- Origin truncates at a delimiter the cache treats as ordinary path content:
  - `/settings/users/list;aaa.js`: origin sees `/settings/users/list`; cache sees a path ending in `.js`.
- Applies across endpoints when the origin framework consistently uses that delimiter.

**Delimiter decoding discrepancy**
- Origin decodes an encoded delimiter and truncates; cache does not decode before matching its rule:
  - `/profile%23wcd.css` (origin decodes `%23` to `#`)
  - `/myaccount%3fwcd.css` (cache stores, then decodes `%3f` to `?` before forwarding)
- Test encoded non-printables (`%00`, `%0A`, `%09`) that may truncate at the origin if decoded.

### Static directory cache rules (normalization discrepancies)

**Origin normalizes, cache does not**
- Payload: `/<static-directory-prefix>/..%2f<dynamic-path>`
- Example: `/assets/..%2fprofile`
  - Cache sees `/assets/..%2fprofile` (prefix `/assets` matches, response cached)
  - Origin normalizes to `/profile` and returns sensitive dynamic content

**Cache normalizes, origin does not**
- Pure traversal is insufficient: the origin would receive its own traversal string and likely error.
- Combine a cache-normalized traversal with a delimiter used by the origin but not the cache:
  - Payload shape: `/<dynamic-path><delimiter><encoded-traversal><static-directory-prefix>`
  - Example: `/profile;%2f%2e%2e%2fstatic`
    - Cache resolves decoded `/profile;/../static` to `/static` (prefix matches, cached)
    - Origin treats `;` as delimiter and returns `/profile`
- Encode all traversal characters to avoid parser ambiguity.

### File name cache rules

- Cache rules match exact names such as `robots.txt`, `index.html`, `favicon.ico`.
- Detection: send `/profile%2f%2e%2e%2findex.html`; if cached, the cache resolves it to `/index.html`.
- Exploitation is only possible when the cache normalizes encoded dot-segments and the origin does not; reuse the directory-method traversal plus an origin delimiter:
  - `/<dynamic-path><delimiter>%2f%2e%2e%2f<filename>`
  - Example: `/profile;%2f%2e%2e%2findex.html`

### Authenticated HTML entries with query cache-busters

Not every WCD needs path confusion or a static extension:

1. Authenticate and request a user-specific page.
2. Replay the exact request and check `X-Cache`/CDN status and `Age`; look for `Cache-Control` lacking `private`/`no-store`.
3. Inspect the body for per-user secrets inside HTML or inline JS (JWT, CSRF token, email, session bootstrap).
4. If globally cacheable, add an attacker-chosen query cache buster (e.g., `/?cacheBuster=1`) so the victim's authenticated response is stored under a predictable URL the attacker can later request without credentials.

### CSPT plus static-extension API caching

A SPA concatenates a user-controlled path segment into an API URL while attaching the victim's auth header/token; an edge cache stores extension-suffixed API responses and does not vary on that auth header.

Example chain:
- Victim visits `https://app.example/user?userId=../../../v1/token.css`.
- SPA fetches `https://api.example/v1/users/info/../../../v1/token.css` with `X-Auth-Token`.
- Browser normalizes the request to `https://api.example/v1/token.css`.
- CDN treats `.css` as static, caches the JSON token publicly.
- Attacker requests `https://api.example/v1/token.css` without auth and receives the token.

Preconditions:
- SPA performs authenticated fetch/XHR to the same API origin (or cross-origin with working CORS).
- Edge caches static-looking extensions and does not include sensitive auth headers in the cache key.
- Base endpoint is non-cacheable, but the suffixed variant slips past edge rules.
- Test suffixes `.css`, `.js`, `.jpg`, `.json`; locate client code that interpolates user input into an API path while attaching auth.

### Compression-dependent cache header loss

Do not infer cache safety from an uncompressed request alone. Compare the same authenticated endpoint with and without `Accept-Encoding: gzip` across status, `Cache-Control`, `Vary`, `Age`, and cache-hit headers. Middleware ordering can drop `private` or `Vary: Authorization` from compressed responses (as seen in the RubyGems legacy API-key advisory). A bare `no-cache` is not equivalent to `private`. Verify actual edge behavior with anonymous replay.

### Smuggling-assisted deception

When deception requires request desync (e.g., response queue misalignment to make a victim issue a crafted cached request), first confirm the smuggling primitive and raw byte behavior with `http_request_smuggling`, then apply the cache-rule analysis above.

## Victim Delivery Constraints (SameSite=Lax)

- Default `SameSite=Lax` cookies are typically not sent on cross-site subresource requests such as `<img>`, `<script>`, XHR, or `fetch`. Such a payload primes only an unauthenticated response.
- Seed authenticated responses with a top-level navigation: a link click, `window.location`, or `<meta http-equiv="refresh" content="0; url=https://target.example/?cacheBuster=1">`.
- Validate both states: confirm the cross-site subresource response lacks victim data, then confirm top-level navigation causes the victim-specific response to be cached.
- This distinction turns a noisy WCD into a targeted account-takeover primitive whenever cached HTML exposes reusable session material.

## Testing Methodology

1. **Map the cache layer** — Identify CDN/proxy/cache headers and confirm cacheability with a unique cache buster.
2. **Find sensitive GET/HEAD/OPTIONS endpoints** — Inspect response bodies for per-user content and secrets.
3. **Classify the cache rule** — Extension, directory prefix, exact filename, or generic authenticated response caching.
4. **Probe origin path handling** — Appended segments, delimiter baselines, encoded delimiters, dot-segment normalization (use non-cacheable methods where needed).
5. **Probe cache path handling** — Same variants with cacheability as the oracle, confirming rule type and normalization behavior.
6. **Combine into a minimal URL** — Origin resolves to dynamic content; cache stores it under a key the attacker can request.
7. **Validate cross-user theft** — Use two isolated synthetic sessions: victim seeds the crafted URL; anonymous attacker requests the same URL and receives the victim canary.
8. **Test delivery path** — Account for `SameSite=Lax` using top-level navigation when cookies are required.
9. **Escalate impact** — Show what sensitive material the cached body exposes (session token, CSRF token, API key, PII) and what it enables within authorization scope.
10. **Clean up** — Purge or expire test cache entries; record exact requests, headers, timing, and remediation guidance.

## Validation

1. Show a victim-specific canary present in the cached response and absent from the anonymous baseline.
2. Provide cache evidence: initial `miss` then `hit` (or `CF-Cache-Status: HIT`, `Age > 0`, clear timing drop) on the exact same URL.
3. Demonstrate the parser disagreement: cache interprets the path as a cacheable static-looking URL while origin returns the dynamic sensitive resource.
4. Prove anonymous retrieval works without the victim's `Cookie`, `Authorization`, or custom auth header.
5. For normalization payloads, show the exact encoded form and explain why the browser does not collapse it before transmission.
6. Reproduce with a second cache-buster key to rule out stale-entry artifacts.
7. Document impact without retaining real secrets, and include remediation guidance.

## False Positives

- Response is cached only per authenticated identity because the cache key varies on `Cookie` or `Authorization`; anonymous replay fails.
- `Cache-Control: private` or `no-store` is enforced at the edge; seeing an `X-Cache` header alone does not prove shared cacheability.
- Cached response is a public/static resource containing no victim-specific data.
- Origin returns `403`, `404`, a login redirect, or an error page for the crafted path rather than sensitive dynamic content.
- Only an unauthenticated response is primed because the test used a cross-site subresource under `SameSite=Lax` without testing top-level navigation.
- The victim's browser normalized or encoded the payload before sending; the cache never saw the intended ambiguous path.
- The apparent "hit" came from a browser or service-worker cache rather than the shared edge cache (use a raw HTTP client and check `Age`/`Via`).

## Impact

- Unauthorized disclosure of authenticated responses: PII, account settings, orders, messages, dashboards.
- Session token, CSRF token, or API key leakage leading to account takeover or API access.
- Public caching of sensitive JSON or bootstrapped SPA state that any visitor can retrieve.
- Multi-user disclosure when shared cache buckets omit credential dimensions.
- Chained impact with CSPT or smuggling for targeted compromise.

## Pro Tips

1. Vary a query cache buster on every probe to avoid stale-entry confusion.
2. Use non-redirecting endpoints for delimiter baselines; redirects can make different paths look identical.
3. Encode traversal payloads—browsers normalize raw `../` before the cache sees the request.
4. Test all cache-rule classes: extension, directory prefix, and exact filename.
5. Try multiple extensions and encodings (`%2e`, `%2f`, `%00`, `%0A`, `%09`), including less common extensions.
6. Inspect cached bodies, not just headers; inline JS often carries the valuable tokens.
7. Confirm anonymously; if the cache varies on auth, it is not cross-user WCD.
8. Compare gzip and identity responses for dropped cache headers.
9. For SPA targets, trace how API URLs are built and look for CSPT into an extension-suffixed cacheable path.
10. Param Miner, Burp's Web Cache Deception Scanner/Scanner, toxicache, and CacheDecepHound can accelerate discovery, but confirm manually with minimal requests.
11. Keep all validation data synthetic and purge test cache entries afterward.

## Summary

Web cache deception exists where a cache rule—extension, directory, filename, or blanket authenticated-response caching—meets a URL interpretation mismatch between cache and origin, and the cache key omits credential dimensions. Establish cacheability and rule type, compare origin and cache path handling, craft the minimal URL that resolves dynamically at the origin while appearing static to the cache, and validate with a victim canary and anonymous retrieval before demonstrating impact. Prevention requires `Cache-Control: private, no-store` on dynamic responses, CDN rules that honor those headers, content-type/extension validation (e.g., Cache Deception Armor), and consistent URL normalization across cache and origin.
