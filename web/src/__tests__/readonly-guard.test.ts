import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

/**
 * The directory this guard scans: `web/src`.
 *
 * `__dirname` and NOT `fileURLToPath(new URL("..", import.meta.url))`. The
 * jsdom environment this suite runs in gives `import.meta.url` an **http://**
 * URL, so fileURLToPath throws `The URL must be of scheme file` before a single
 * test runs — verified, not assumed. Vite's transform provides `__dirname` here
 * and it resolves to this file's real on-disk directory.
 */
const SRC = join(__dirname, "..");

/**
 * Walk the shipped source tree.
 *
 * `mocks`, `test` and `__tests__` are excluded because they are NOT shipped:
 * MSW handlers legitimately reference `https://api.test`, and this very file
 * plus src/test/readOnly.ts contain the forbidden literals ("POST",
 * "role='button'") as the patterns they match on. Scanning them would make the
 * guard trip over its own definition.
 *
 * **CSS IS INCLUDED, and that is load-bearing.** A ts/tsx-only walker cannot
 * see `src/index.css` — and CSS is where an external asset most naturally
 * enters a Vite app, via `@import url(https://fonts.googleapis.com/…)` or
 * `@font-face { src: url(https://…) }`. Scanning only TypeScript would make
 * "no external assets" a fact about TypeScript rather than about the app.
 */
function sourceFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    if (entry === "mocks" || entry === "__tests__" || entry === "test") continue;
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) sourceFiles(full, acc);
    else if (/\.(ts|tsx|css)$/.test(entry) && !/\.test\.tsx?$/.test(entry)) acc.push(full);
  }
  return acc;
}

const FILES = sourceFiles(SRC).map((path) => ({ path, text: readFileSync(path, "utf8") }));

/**
 * The web ROOT — `web/`, one level above `src/`. Same `__dirname` base as SRC
 * and for the same reason (see above): `import.meta.url` is an http:// URL here.
 */
const WEB_ROOT = join(SRC, "..");

/**
 * Files OUTSIDE `src/` that can still pull in a remote asset at runtime.
 *
 * WHY THIS EXISTS AS A SECOND LIST. The `src/` walker above roots at `src/`, so
 * `web/index.html`, `web/public/**` and `web/vite.config.ts` were scanned by
 * NOTHING — and `index.html` is the canonical place a Vite app acquires
 * `<link href="https://fonts.googleapis.com/…">`, precisely the violation the
 * no-external-assets rule exists to prevent. There was no live violation; this
 * closes a future-regression hole.
 *
 * It is deliberately NOT folded into `FILES`: that array's floor is a MEASURED
 * count with a membership check attached, and growing it by a handful of
 * unrelated files would invalidate the measurement and couple two scans that
 * fail for different reasons.
 *
 * `vite.config.ts` IS INCLUDED, named explicitly rather than by a `web/*.ts`
 * glob — a glob would also pull in the generated, gitignored `vite.config.d.ts`.
 * The build config is where a CDN `base`, an external proxy target, or an
 * injected remote script tag would naturally land, so it is worth the one line.
 * `dist/` is never walked: it is generated output, not source.
 */
/**
 * TEXT FILES ONLY, and that restriction is deliberate.
 *
 * `public/` holds two text files today, but a favicon, an OG image or a
 * self-hosted `.woff2` is a near-certain future addition — and read as UTF-8,
 * arbitrary binary can contain a byte run that matches `//label.tld` by pure
 * chance. That would be a FALSE POSITIVE in the exact gate meant to protect
 * against future regressions, and a gate that fails for a reason nobody can act
 * on is one the next person weakens or deletes. Scanning a font for a URL proves
 * nothing anyway: a binary asset committed to `public/` is already local, which
 * is the property this rule is defending.
 */
const TEXT_ASSET = /\.(html|json|js|mjs|cjs|ts|css|txt|svg|webmanifest|xml)$/i;

function publicFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) publicFiles(full, acc);
    else if (TEXT_ASSET.test(entry)) acc.push(full);
  }
  return acc;
}

const ASSET_FILES = [
  join(WEB_ROOT, "index.html"),
  join(WEB_ROOT, "vite.config.ts"),
  ...publicFiles(join(WEB_ROOT, "public")),
].map((path) => ({ path, text: readFileSync(path, "utf8") }));


/**
 * Strip comments before scanning for origins, WITHOUT blinding the scan.
 *
 * THE BUG THIS AVOIDS (found by mutation-testing the original rule): a naive
 * `/\/\/.*$/gm` matches the FIRST `//` on the line — which, in
 * `const x = "https://cdn.evil.com/a.js"`, is the one inside the SCHEME. It
 * truncates the line to `const x = "https:` and the origin pattern then finds
 * nothing. The comment stripper ate precisely the violations the rule exists to
 * catch, so the rule could not fail on a single-line string URL.
 *
 * The lookbehind therefore refuses to treat `//` as a comment when it is
 * preceded by:
 *   - `:`  — the tail of a `://` scheme
 *   - `/`  — the second slash of `://`, or a `///` comment's own body
 *   - `"`, `'`, `` ` ``, `(` — the start of a PROTOCOL-RELATIVE url
 *     (`src="//cdn.evil.com/a.js"`, `url(//cdn…)`). Without this the stripper
 *     deletes the entire URL and the scheme-less form of the violation becomes
 *     invisible — the same blindness as above, one variant over.
 *
 * CSS needs no special handling: it has no `//` line comments, so only the
 * block-comment strip applies there, and that is shared.
 */
function stripComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(?<!["'`(:/])\/\/.*$/gm, "");
}

/**
 * A third-party origin, with or without a scheme.
 *
 * The scheme is OPTIONAL (`(?:https?:)?`) because `//cdn.evil.com/a.js` loads
 * exactly the same remote asset as `https://cdn.evil.com/a.js` — a pattern that
 * required the scheme would wave through the shorter form. The allowlist covers
 * the origins the test fixtures legitimately name.
 *
 * TWO CORRECTIONS, each mutation-tested by the cases in `describe("the origin
 * pattern")` below.
 *
 * 1. THE ALLOWLIST LOOKAHEAD IS ANCHORED. `(?!localhost|api\.test|oauth\.test)`
 *    is a bare prefix test, so it exempted every host that merely STARTS with an
 *    allowlisted name: `https://localhost.evil.com` and `https://api.test.evil.com`
 *    are third-party origins that slipped straight through. The trailing
 *    `(?![a-z0-9.-])` requires the allowlisted host to END there — the next
 *    character must be `/`, `:`, a quote, or end-of-string — so only the real
 *    `localhost:8000` and `api.test/v1` are exempt.
 *
 * 2. IP LITERALS ARE CAUGHT. The host alternation carries an explicit
 *    dotted-quad branch: `https://203.0.113.5/a.js` loads a remote asset just as
 *    surely as a named host, but a pattern ending in `\.[a-z]{2,}` cannot match a
 *    numeric TLD. Verified not to false-positive on the real tree (SVG path data
 *    in ProviderIcon.tsx contains dotted decimals, but never behind a `//`).
 */
const EXTERNAL_HOST = String.raw`(?:[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})`;
const EXTERNAL_ORIGIN = new RegExp(
  String.raw`(?:https?:)?\/\/(?!(?:localhost|api\.test|oauth\.test)(?![a-z0-9.-]))` + EXTERNAL_HOST,
  "i",
);

describe("Phase 4 writes funnel through one narrow, audited surface", () => {
  /**
   * The guard's own liveness check: a walker that silently stops recursing
   * returns 3 files (App.tsx, main.tsx, vite-env.d.ts) and every rule below
   * then passes by scanning almost nothing.
   *
   * MEASURED AT 43 files on 2026-08-10 with this exact walker (42 ts/tsx plus
   * src/index.css); Phase 4's new hooks/lib files moved that to 48 files on
   * 2026-08-11. The floor stays 35 — comfortably below today's count so
   * legitimate deletion or consolidation does not produce a false alarm, and
   * far enough above the broken-walker value of 3 to catch the failure this
   * exists for. A drop below 35 means the walker broke, not that the app
   * shrank; it is intentionally NOT bumped to track the current count exactly,
   * since that would make routine file additions fail this liveness check.
   */
  it("scans the real source tree, not an empty or truncated one", () => {
    expect(FILES.length).toBeGreaterThanOrEqual(35);
  });

  /**
   * A count alone can be right for the wrong reason — 48 files from the wrong
   * directory still satisfies the floor. These three are load-bearing members:
   * client.ts is the file the write-name rule greps, time.ts is the file the
   * Intl rule exempts, and AuditPage.tsx proves pages/ was reached.
   */
  it("includes the files the rules below depend on reaching", () => {
    const paths = FILES.map((f) => f.path);
    for (const expected of [
      join("api", "client.ts"),
      join("lib", "time.ts"),
      join("pages", "AuditPage.tsx"),
    ]) {
      expect(
        paths.some((p) => p.endsWith(expected)),
        `walker never reached ${expected}`,
      ).toBe(true);
    }
  });

  /**
   * SUCCESSOR to "uses no mutation hook anywhere" (Phase 3b). Phase 4 adds
   * exactly four `useMutation` call sites (the write hooks), so banning the
   * hook outright is no longer the invariant worth enforcing.
   *
   * THE INVARIANT (one sentence): no code path writes fabricated data into
   * the query cache before the server has confirmed the mutation — every
   * cache update must originate from a real response via invalidate-and-
   * refetch, never a locally-guessed value.
   *
   * THREE ways that invariant is violated in TanStack's actual API surface —
   * an EARLIER DRAFT of this comment claimed `setQueryData`/`setQueriesData`
   * were "the only two members that write fabricated data", which was
   * FALSE and is exactly the overstated-guard mistake this file warns
   * against: `Query.setData()`, reached via
   * `queryClient.getQueryCache().find(...)`, is a third, independent write
   * path that was missing entirely from the first draft (`removeQueries`/
   * `resetQueries`/`cancelQueries` genuinely do not fabricate data and stay
   * out of scope):
   *
   *   (a) An `onMutate` callback — TanStack's designated hook for staging an
   *       optimistic write before the server answers.
   *   (b) A direct `setQueryData`/`setQueriesData` call from anywhere in a
   *       mutation's lifecycle (`onSuccess`/`onError`/`onSettled`) — that IS
   *       an optimistic-shaped write even without `onMutate` wiring it in.
   *   (c) A direct `Query.setData()` call on an object obtained from
   *       `getQueryCache()` — the SAME fabrication, reached through the
   *       cache's own query objects instead of the `QueryClient` convenience
   *       methods in (b).
   *
   * EVASIONS FOUND AND CLOSED WHILE WRITING THIS RULE — each against a
   * PATTERN, not the invariant, which is why the invariant is stated above
   * every pattern:
   *
   *   1. Property syntax alone (`/\bonMutate\s*:/`) misses the object-method
   *      SHORTHAND `onMutate(vars) { ... }` — no colon appears, since the
   *      shorthand form is itself the property definition. Closed by
   *      matching `onMutate` followed by EITHER `:` or `(`.
   *   2. A dot-only cache-write pattern misses the bracket-notation evasion
   *      `qc["setQueryData"](...)`. Closed by matching the bracket form for
   *      BOTH `setQueryData` and `setQueriesData` (plural — the multi-query
   *      sibling is an equally real fabrication API and was missing
   *      entirely from the first draft).
   *   3. Even with both of the above, a `getQueryCache().find(...).setData(...)`
   *      call names neither `setQueryData` nor `setQueriesData` at all — it
   *      reaches the SAME fabrication through the `Query` object's own
   *      `setData` method. Closed by also matching bare `.setData(`/
   *      `["setData"](`. `Query.setData` is not a common enough method name
   *      elsewhere to risk false positives in this tree (verified: no
   *      existing `.setData(` call anywhere in shipped source before this
   *      rule was written).
   *   4. Even with all of the above, a DESTRUCTURED local defeats every one
   *      of them: `const { setQueryData } = queryClient; setQueryData(key,
   *      value);` calls the method with NO RECEIVER TOKEN at all — not
   *      `.setQueryData(` (no dot) and not `["setQueryData"](` (no bracket).
   *      Verified directly: this shape left the suite green before this
   *      check existed. A BARE-WORD pattern (matching `setQueryData(`
   *      anywhere, receiver or not) would close it, but was rejected as the
   *      fix: a bare identifier is far more false-positive-prone than a
   *      receiver-anchored one — it would also fire on a JSDoc mention, an
   *      `import type { ... }` line, or an unrelated local function that
   *      merely happens to share the name. Closed instead with a NARROWER,
   *      EXACT pattern targeting the destructuring syntax itself: a `{...}`
   *      binding pattern containing one of the three names, followed by `=`
   *      (`const { setQueryData } = x`, `const { setQueryData: alias } = x`,
   *      multi-line and multi-name destructures, and destructuring straight
   *      off a call). Verified this does NOT match prose, `import type`, a
   *      type/interface member, or an object literal's property list — none
   *      of those end in a closing `}` immediately followed by `=`.
   *
   * `useMutation`'s OWN options object also accepts `onMutate` as a property
   * value (`{onMutate: fn}`) — the colon form — which is why both shapes are
   * matched rather than only the shorthand.
   *
   * ACKNOWLEDGED, NOT CHASED FURTHER (per explicit instruction after this
   * round): a destructured local reached through an intermediate rename
   * chain (`const { setQueryData: a } = qc; const b = a; b(...)`) or built by
   * any of the reflection/string-construction techniques already documented
   * as unclosable on the "no raw network request" rule below would still
   * evade every pattern here. Not treated as closed; the guard's job is to
   * catch the idiomatic shapes, not to be a data-flow analyzer.
   */
  it("declares no optimistic cache write anywhere (onMutate or setQueryData)", () => {
    // Matches `onMutate:` (property) and `onMutate(` (shorthand method) —
    // no other legitimate identifier in TanStack's API is named onMutate, so
    // this does not need a narrower anchor.
    const onMutateOffenders = FILES.filter((f) => /\bonMutate\s*[:(]/.test(f.text));
    expect(onMutateOffenders.map((f) => f.path)).toEqual([]);

    // Matches `.setQueryData(`/`.setQueriesData(`/`.setData(` and the
    // bracket-notation form of all three:
    // `["setQueryData"](`/`['setQueriesData'](`/`["setData"](`. `setData` is
    // `Query`'s own write method, reached via `getQueryCache().find(...)`
    // rather than through the `QueryClient` convenience methods.
    const CACHE_WRITE_NAME = String.raw`set(?:Quer(?:y|ies))?Data`;
    const cacheWriteOffenders = FILES.filter((f) =>
      new RegExp(
        String.raw`(?:\.${CACHE_WRITE_NAME}|\[["']${CACHE_WRITE_NAME}["']\])\s*\(`,
      ).test(f.text),
    );
    expect(cacheWriteOffenders.map((f) => f.path)).toEqual([]);

    // Matches a DESTRUCTURED local binding one of the three names out of any
    // object (`const { setQueryData } = queryClient`, an aliased
    // `{ setQueryData: sq }`, or a multi-name/multi-line destructure) — the
    // call site itself then carries no receiver token and evades both
    // patterns above. Deliberately NOT a bare-word ban on the name anywhere
    // in the file (see docblock): that would also flag prose, an
    // `import type`, or a type/interface member. This pattern only matches a
    // `{...}` binding immediately followed by `=`, which none of those are.
    const destructureOffenders = FILES.filter((f) =>
      new RegExp(String.raw`\{[^{}]*\b${CACHE_WRITE_NAME}\b[^{}]*\}\s*=`).test(f.text),
    );
    expect(destructureOffenders.map((f) => f.path)).toEqual([]);
  });

  /**
   * KNOWN LIMITATION, DELIBERATELY ACCEPTED. This is a textual count, not a
   * control-flow analysis: an `invalidateQueries(` call inside a provably
   * dead branch (e.g. `if (false) { ... }`) still counts, so this rule alone
   * cannot prove the call actually RUNS on the success path. It is caught
   * instead by the behavioral layer — `hooks/__tests__/mutations.test.tsx`
   * spies on `QueryClient.invalidateQueries` per hook and asserts it fires
   * for real, which no static grep can substitute for. This rule's job is
   * narrower: catch the far more common mistake of a mutation added with NO
   * invalidation call anywhere in the file at all.
   */
  it("invalidates at least once per useMutation call site, in the same file", () => {
    const mutationFiles = FILES.filter((f) => /\buseMutation\s*[<(]/.test(f.text));
    expect(
      mutationFiles.length,
      "no file declares useMutation — this rule would pass vacuously; " +
        "if the hooks moved or were renamed, repoint this guard",
    ).toBeGreaterThan(0);

    for (const f of mutationFiles) {
      const mutationCount = (f.text.match(/\buseMutation\s*[<(]/g) ?? []).length;
      const invalidateCount = (f.text.match(/\.invalidateQueries\s*\(/g) ?? []).length;
      expect(
        invalidateCount,
        `${f.path} declares ${mutationCount} useMutation call(s) but only ` +
          `${invalidateCount} invalidateQueries call(s) — every mutation must ` +
          "invalidate on success",
      ).toBeGreaterThanOrEqual(mutationCount);
    }
  });

  /**
   * SUCCESSOR to "issues no non-GET HTTP method" (Phase 3b). Phase 4 issues
   * POST from exactly one place: `web/src/api/client.ts`'s private `post`
   * helper.
   *
   * THE INVARIANT (one sentence): no file outside `client.ts` can originate a
   * network request — by ANY browser API capable of one, not only `fetch` —
   * because every write's error handling, headers, and tests live in that one
   * file and nowhere else may bypass it.
   *
   * THREE REQUEST-ISSUING SURFACES, not one. `fetch` is the obvious one, but
   * `navigator.sendBeacon` and `XMLHttpRequest` both leave the page and reach
   * a server exactly as surely, and a rule that names only `fetch` is
   * "no-POST" reworded, not "no bypass of client.ts". Confirmed there is no
   * existing legitimate use of either in shipped source, so no exemption is
   * needed for them.
   *
   * EVASIONS FOUND AND CLOSED WHILE WRITING THIS RULE, each against the
   * PATTERN before it, which is why they are listed against the invariant
   * above rather than trusted to generalize on their own:
   *
   *   1. A direct call (`fetch(...)`) alone misses `const doIt = window.fetch;
   *      doIt(...)` — the alias is never itself called under the literal name
   *      "fetch". Closed by also matching a DOTTED property access on the
   *      global (`window.fetch`, `globalThis.fetch`, `self.fetch`), called or
   *      merely referenced.
   *   2. The dotted-access pattern alone misses `globalThis["fetch"]` —
   *      bracket/computed access never contains a literal `.fetch`. Closed by
   *      also matching the bracket form, `["fetch"]`/`['fetch']`, on any of
   *      the three global receivers.
   *
   * NEITHER `fetch` pattern flags `fetchImpl`, `refetch`, `fetchNextPage`, or
   * prose like "already fetched" — both require a word boundary immediately
   * before `fetch`, and the property-access forms additionally require an
   * explicit receiver (`.` or a bracket) rather than matching the bare word.
   *
   * NO EXEMPTION IS NEEDED for `config/runtime.ts`.
   * `loadConfig(fetchImpl: typeof fetch = fetch)` names the bare global
   * identifier `fetch` as a type operand and a default value — neither a
   * call, a dotted access, nor a bracket access — so it trips no pattern
   * here. Verified directly: checked by removing a draft exemption for that
   * exact path and confirming the suite still passed with it absent.
   *
   * ACKNOWLEDGED, UNCLOSABLE LIMIT (same class as the one documented on the
   * write-method-allowlist rule below): `globalThis[["f","e","t","c","h"]
   * .join("")]` builds the string `"fetch"` at RUNTIME without the literal
   * substring `fetch` ever appearing in source text, then performs a truly
   * dynamic bracket lookup. Verified directly: this evades every pattern
   * above. No literal-text regex can see through runtime string
   * construction — this is not a missed spelling to chase with one more
   * alternation, it is the boundary of what static text scanning can prove.
   * Not treated as closed; mitigated by code review, not a guard rule.
   */
  it("issues no raw network request outside the API client (fetch, sendBeacon, XHR — including aliasing)", () => {
    const CLIENT = join("api", "client.ts");
    const GLOBAL_RECEIVER = String.raw`(?:window|globalThis|self)`;
    const rawRequest = new RegExp(
      String.raw`\bfetch\s*\(` +
        String.raw`|[\w\]]\.fetch\b` +
        String.raw`|${GLOBAL_RECEIVER}\s*\[\s*["']fetch["']\s*\]` +
        String.raw`|\bsendBeacon\b` +
        String.raw`|\bXMLHttpRequest\b`,
    );
    const offenders = FILES.filter((f) => !f.path.endsWith(CLIENT) && rawRequest.test(f.text));
    expect(offenders.map((f) => f.path)).toEqual([]);
  });

  /**
   * The create call is the one write endpoint with a REQUIRED replay-safety
   * header (`missing_idempotency_key` is a 400 otherwise, and core is never
   * called). A layering rule that only checked "no raw fetch" would miss a
   * `createRequest` that forgot the header entirely — this asserts the
   * header's presence in the one file allowed to issue it.
   */
  it("the create call carries an Idempotency-Key header", () => {
    const CLIENT = join("api", "client.ts");
    const client = FILES.find((f) => f.path.endsWith(CLIENT));
    expect(
      client,
      `${CLIENT} was not found — if the API client moved, repoint this guard`,
    ).toBeDefined();
    // stripComments, not the raw text: client.ts's docstrings ALSO name
    // "Idempotency-Key" in prose (twice), so a raw `.toContain` check passes
    // even with the real header line deleted — verified directly by removing
    // only `"Idempotency-Key": idempotencyKey,` from createRequest and
    // confirming the unstripped check stayed green. Stripping comments first
    // means only the literal header key in executable code can satisfy this.
    expect(stripComments(client!.text)).toContain("Idempotency-Key");
  });

  /**
   * SUCCESSOR to "declares no client method whose name implies a write"
   * (Phase 3b). That rule's own comment already conceded its limitation: it
   * could only ever grep for a false positive, never enumerate a true
   * allowlist, because the moment ANY write verb existed the grep had to be
   * removed wholesale.
   *
   * THE INVARIANT (one sentence): `ApiClient` exposes exactly four ways to
   * reach the private `post` transport helper — the class's only route to a
   * non-GET request — and no fifth, under any name or any indirection.
   *
   * TWO CHECKS, because either alone has a gap PROVEN while writing this
   * rule — twice, against two different indirections:
   *
   * (a) An EXACT allowlist over the class's real own property names whose
   *     NAME matches a write verb. On its own this is NOT enough: a fifth
   *     write method named outside the anticipated vocabulary — e.g.
   *     `submitSomething` — never enters the filtered set and the allowlist
   *     comparison passes cleanly while the method sits right there in the
   *     class. Verified directly: adding exactly such a method left this
   *     check green.
   * (b) A count of every occurrence of the bare TOKEN `this.post` — not a
   *     call-site pattern requiring `(` or `<` immediately after. The FIRST
   *     draft of this check required an immediate call (`this\.post\s*[<(]`)
   *     and was defeated by `const p = this.post.bind(this); p(...)` — the
   *     token `this.post` is followed by `.bind`, never by `(` or `<`, so a
   *     call-shaped pattern never sees it even though the method sits right
   *     there calling `post` through an alias. The bare-token form counts
   *     `this.post` wherever it appears — as a call, a `.bind`/`.call`/
   *     `.apply`, or a bare reference assigned to a variable — so aliasing
   *     the reference does not remove it from the count. Verified directly:
   *     adding `this.post.bind(this)` as a fifth call path moved the count
   *     from 4 to 5.
   *
   * RESIDUAL GAP, STATED RATHER THAN OVERSTATED: this is still a token count,
   * not a data-flow analysis. A write that reaches the network WITHOUT ever
   * typing the token `this.post` in client.ts — e.g. by re-implementing the
   * POST transport inline instead of calling the shared helper — would not
   * move this count. That shape is caught by a DIFFERENT rule instead: the
   * "no raw network request outside the API client" rule above forces any
   * such reimplementation to still live inside client.ts (nothing else may
   * reference `fetch`/`sendBeacon`/`XMLHttpRequest`), and the write-method
   * allowlist in (a) still catches it if it is named after a write verb.
   *
   * (c) A THIRD, INDEPENDENT check closes a gap neither (a) nor (b) covers:
   *     `Object.defineProperty(ApiClient.prototype, "probeX", {...})`,
   *     attached at MODULE LOAD outside the `class` body entirely, is never
   *     a `methodName(` declaration in source text — (a) cannot see it by
   *     name (it need not be verb-prefixed) and (b) cannot see it if its
   *     body reaches `post` via bracket-string access (`this["post"]`) rather
   *     than the dotted token `this.post`. `Object.getOwnPropertyNames`
   *     DOES enumerate non-enumerable members added this way (verified: a
   *     `defineProperty`d member with `enumerable: false` still appears in
   *     the list), so an EXACT SET comparison over the full own-property list
   *     — not merely the verb-filtered subset in (a) — catches any added
   *     member regardless of name, attachment mechanism, or what it calls
   *     internally. Verified directly: adding such a property moved this
   *     set and failed the comparison while leaving (a) and the bare-token
   *     count in (b) unchanged.
   *
   * ACKNOWLEDGED, UNCLOSABLE LIMIT: none of (a)/(b)/(c) can see a write that
   * never adds or names a NEW property at all — e.g. code elsewhere calling
   * one of the four sanctioned methods through
   * `Object.getPrototypeOf(client)[["p","o","s","t"].join("")]`-style
   * string-built reflection, or building the literal `"fetch"` string via
   * character-array concatenation before doing a computed lookup. No literal-
   * text pattern can see through runtime string construction; this is a
   * fundamental limit of static text scanning, not a missed spelling, and is
   * not treated as closed. No behavioral test closes it either — a spy
   * cannot distinguish a legitimate call to a sanctioned method from an
   * obfuscated one reaching the exact same code path. Defense in depth (code
   * review, no legitimate reason for this codebase to ever construct a
   * property name at runtime) is the accepted mitigation, not a guard rule.
   *
   * CORRECTION 1 (kept from Phase 3b, same defect class): the original wrote
   * `FILES.find(...)!` and asserted `toBeDefined()` on the next line, so a
   * missing/moved client.ts would throw a raw TypeError instead of reporting
   * the real problem. The path is still resolved explicitly and its absence
   * still fails loudly, naming what moved.
   */
  // Phase 6 Task 16 widened this from seven write methods to twelve, and bumped
  // all three transport tripwires in the same commit (this.post 5->7,
  // this.put 1->2, this.delete 1->3) — exactly the conscious act of review the
  // docblock above demands of any new write path.
  //
  // Phase 7 widened this from twelve to thirteen (the deny-by-default
  // posture write method, later deleted in Task 10 — see below), and bumped
  // `this.put`'s tripwire from 2 to 3 in that commit — `this.post`
  // and `this.delete` were UNCHANGED, which is the evidence it added no other
  // write path.
  //
  // Task 11 (approval workflows) widens this from thirteen to SIXTEEN:
  // `createWorkflow`, `updateWorkflow`, `deleteWorkflow` all match the write
  // verb regex. `this.post` moves 7 -> 8 (createWorkflow); `this.put` moves
  // 3 -> 5 (updateWorkflow AND reorderWorkflows); `this.delete` moves 3 -> 4
  // (deleteWorkflow). `reorderWorkflows` does NOT match the verb allowlist
  // (it is not named create/update/delete/...), so it and `listWorkflows`
  // move ONLY the exact-set backstop below, not the allowlist and not a
  // transport tripwire on their own — which is why `this.put` moves by TWO
  // while the verb allowlist grows by THREE: that mismatch is exactly the
  // evidence `reorderWorkflows` reaches `put` without being verb-named.
  //
  // Task 9 (ruleset admin API) widens this from sixteen to SEVENTEEN:
  // `updateRuleset` (PUT /v1/rules) matches the verb regex, so `this.put`
  // moves 5 -> 6 and the allowlist grows by one. `getRuleset` does NOT match
  // the verb regex, so it moves ONLY the exact-set backstop below, same as
  // `listWorkflows` above. `this.post` and `this.delete` are UNCHANGED —
  // that unchanged pair is the evidence this adds no other write path.
  //
  // CONSOLE ROLES EXTENSION: `updateConsoleRoles` (PUT /v1/console-roles)
  // matches the verb regex, so the allowlist grows by one and `this.put` moves
  // 4 -> 5. `getConsoleRoles` (GET) moves ONLY the exact-set backstop below.
  // `this.post` and `this.delete` are UNCHANGED, the evidence this adds no
  // other write path.
  //
  // TASK 10 REMOVAL (ordered access-rules console replaces the per-
  // permission access-control model) narrows this from seventeen to
  // THIRTEEN. Four verb-named write methods are deleted: the three
  // per-permission CRUD writes and the deny-by-default posture write — their
  // backend routes were deleted outright in Task 6, and
  // `getRuleset`/`updateRuleset` (already present since Task 9) are their
  // sole replacement. `this.post` moves 8 -> 7 (the per-permission CREATE
  // alone used it). `this.put` moves 6 -> 4 — TWO removed, not one: the
  // per-permission UPDATE AND the posture write both routed through `put`
  // (the same "more than one call site per commit" arithmetic Task 11's own
  // extension recorded in the other direction). `this.delete` moves 4 -> 3
  // (the per-permission DELETE alone). The per-permission LIST and the
  // posture READ were GETs that moved only the exact-set backstop below,
  // never the allowlist or a transport tripwire — removing them moves that
  // backstop back down, nothing else.
  //
  // Manual account sync widens this from thirteen to FOURTEEN:
  // `createAccountSync` (POST /v1/admin/account-sync) matches the verb regex,
  // so `this.post` moves 7 -> 8 and the allowlist grows by one.
  // `getAccountSyncStatus` (GET) moves ONLY the exact-set backstop, the same
  // as `listWorkflows`. `this.put` and `this.delete` are UNCHANGED.
  it("declares exactly the eighteen write methods on ApiClient, nothing else", async () => {
    const CLIENT = join("api", "client.ts");
    const client = FILES.find((f) => f.path.endsWith(CLIENT));
    expect(
      client,
      `${CLIENT} was not found — if the API client moved, repoint this guard; ` +
        "a guard that greps a missing file reports no violations and proves nothing",
    ).toBeDefined();

    const { ApiClient } = await import("../api/client");
    const names = Object.getOwnPropertyNames(ApiClient.prototype);
    const writeNames = names
      .filter((n) => /^(create|update|delete|approve|deny|revoke)[A-Z]\w*$/.test(n))
      .sort();
    expect(writeNames).toEqual(
      [
        "approveRequest",
        "createApiKey",
        "createRequest",
        "denyRequest",
        "revokeApiKey",
        "revokeGrant",
        "updateAutoApprove",
        "updateIdentity",
        // Phase 6 Task 16: SCIM token lifecycle (the per-permission CRUD
        // that used to sit here, and Phase 7's posture write, were both
        // deleted in Task 10; see the removal note above).
        "createScimToken",
        "revokeScimToken",
        // Task 11: approval-workflow CRUD. `reorderWorkflows` and
        // `listWorkflows` do NOT appear here — neither matches the verb
        // regex — they move only the exact-set backstop below.
        "createWorkflow",
        "updateWorkflow",
        "deleteWorkflow",
        // Manual account sync: `POST /v1/admin/account-sync` matches the verb
        // regex (`createAccountSync`), so `this.post` moves 7 -> 8 and the
        // allowlist grows by one. `getAccountSyncStatus` is a GET and moves
        // ONLY the exact-set backstop below.
        "createAccountSync",
        // AWS sandbox leases: both POSTs match the verb regex
        // (`createSandboxLease`, `createSandboxExtension`), so `this.post`
        // moves 8 -> 10 and the allowlist grows by two. `getMySandbox` and
        // `listSandboxLeases` are GETs and move ONLY the exact-set backstop.
        "createSandboxLease",
        "createSandboxExtension",
        // Task 9: the ordered ruleset admin API. `getRuleset` does NOT appear
        // here — it does not match the verb regex — it moves only the
        // exact-set backstop below.
        "updateRuleset",
        // Console roles: PUT /v1/console-roles matches the verb regex.
        // `getConsoleRoles` (GET) does not appear here.
        "updateConsoleRoles",
        // GitHub JIT web requests: POST /v1/github/requests matches the verb
        // regex, so `this.post` moves 11 -> 12. The three GitHub reads
        // (identity, repositories, my requests) are GETs and move ONLY the
        // exact-set backstop below.
        "createGitHubRequest",
      ].sort(),
    );

    // Bare-token backstop, deliberately NOT anchored to an immediate call —
    // see the docblock above for why a call-shaped pattern was defeated by
    // `this.post.bind(this)`. Comment-stripped: client.ts's own prose (this
    // docblock included) legitimately says "this.post" too, and counting the
    // raw text would make the number drift with unrelated documentation
    // edits rather than with the number of real write paths. This is a MAGIC
    // NUMBER and a deliberate tripwire: a further legitimate write endpoint
    // reached through `this.post` must bump this in the same commit that
    // adds it, as a conscious act of review. Phase 5 Task 13 bumped this from
    // 4 to 5 by adding `createApiKey`. Task 11 bumped this 7 -> 8 by adding
    // `createWorkflow`. TASK 10 REMOVAL drops this 8 -> 7: `createPolicy`
    // (the only Phase-6 method that used `post`) is deleted. The AWS sandbox
    // lane bumped this 8 -> 10 by adding `createSandboxLease` and
    // `createSandboxExtension`.
    const postTokenCount = (stripComments(client!.text).match(/\bthis\.post\b/g) ?? []).length;
    expect(
      postTokenCount,
      `client.ts references this.post ${postTokenCount} time(s) in executable code; ` +
        "expected exactly 12 — a write method named outside " +
        "{create,update,delete,approve,deny,revoke}, or one reached via " +
        "this.post.bind/.call/.apply, would not appear in the name-based allowlist " +
        "above but WOULD move this count",
    ).toBe(12);

    // The SAME tripwire, over `this.delete` — the second transport helper
    // Task 13 added for `DELETE /v1/api-keys/{key_id}` (its 204-no-body
    // response cannot go through `post`). Without an independent count here,
    // a write reached exclusively via `this.delete` would move neither this
    // rule's post-count nor (if named outside the verb allowlist) the
    // name-based check above. Task 11 bumped this 3 -> 4 by adding
    // `deleteWorkflow`. TASK 10 REMOVAL drops this 4 -> 3: `deletePolicy`
    // (the only Phase-6 method that used `delete`) is deleted.
    const deleteTokenCount = (stripComments(client!.text).match(/\bthis\.delete\b/g) ?? []).length;
    expect(
      deleteTokenCount,
      `client.ts references this.delete ${deleteTokenCount} time(s) in executable code; ` +
        "expected exactly 3 (revokeApiKey, revokeScimToken, deleteWorkflow) — " +
        "a write reached via this.delete.bind/.call/.apply would not appear in the " +
        "name-based allowlist above but WOULD move this count",
    ).toBe(3);

    // The SAME tripwire again, over `this.put` — the THIRD transport helper
    // Task 14 added for `PUT /v1/config/auto-approve`. Unlike `delete`, `put`
    // DOES return a body (so it reuses `post`'s JSON-parsing tail), which is
    // exactly why it needed its own helper rather than folding into either
    // existing one: reusing `post` would have sent the wrong HTTP method, and
    // reusing `delete` would have thrown on the real response body.
    //
    // Phase 7 bumped this 2 -> 3: the posture write was a body-returning
    // PUT of the same shape as `updateAutoApprove`, so it reused this helper
    // rather than adding a fourth.
    //
    // Task 11 bumped this 3 -> 5 — TWO new call sites, not one:
    // `updateWorkflow` (a verb-named write, already in the allowlist above)
    // AND `reorderWorkflows` (which is NOT verb-named — `PUT
    // /v1/workflows/order` is a body-returning PUT of the same shape, so it
    // reuses this helper too, but its name matches no verb in the regex and
    // so moves only this tripwire and the exact-set backstop below, never
    // the allowlist).
    //
    // Task 9 bumped this 5 -> 6: `updateRuleset` (PUT /v1/rules) is a
    // body-returning PUT, verb-named, so it moved both this tripwire and the
    // allowlist above. `getRuleset` (GET) does not touch `this.put` at all.
    //
    // TASK 10 REMOVAL drops this 6 -> 4 — TWO removed, not one, mirroring
    // Task 11's own asymmetry in the other direction: the per-permission
    // UPDATE (a verb-named write, removed from the allowlist above too) AND
    // the posture write (ALSO verb-named and ALSO removed from the
    // allowlist — unlike `reorderWorkflows`, both deleted methods here were
    // already counted in the allowlist, so the allowlist drops by exactly
    // four while this tripwire drops by only two: the per-permission CREATE
    // and DELETE, the other two allowlist removals, used `post`/`delete`
    // respectively, not `put`).
    const putTokenCount = (stripComments(client!.text).match(/\bthis\.put\b/g) ?? []).length;
    expect(
      putTokenCount,
      `client.ts references this.put ${putTokenCount} time(s) in executable code; ` +
        "expected exactly 5 (updateAutoApprove, updateWorkflow, reorderWorkflows, " +
        "updateRuleset, updateConsoleRoles) — a write reached via this.put.bind/.call/.apply would not " +
        "appear in the name-based allowlist above but WOULD move this count",
    ).toBe(5);

    // Exact-set backstop over EVERY own property name, not only the
    // verb-filtered subset above. Catches a member added via
    // `Object.defineProperty` outside the class body — named anything,
    // enumerable or not, reaching `post`/`put`/`delete` via bracket-string
    // access or not — because it changes this set regardless of any of that.
    // `get`/`post`/`put`/`getPage`/`delete` are the private transport
    // helpers; `constructor` is synthesized by every class.
    expect(names.sort()).toEqual(
      [
        "constructor",
        "get",
        "post",
        "put",
        "delete",
        "getPage",
        "getMe",
        "listRequests",
        "getRequest",
        "listGrants",
        "listAudit",
        "listAccounts",
        // Task 16 adds the provider catalog through the same GET-only client
        // transport. This read is part of the exact public surface; it does
        // not add or widen any write method.
        "listProviders",
        "listRoles",
        "listApiKeys",
        "createRequest",
        "createApiKey",
        "approveRequest",
        "denyRequest",
        "revokeGrant",
        "revokeApiKey",
        "getAutoApprove",
        "updateAutoApprove",
        "updateIdentity",
        // Phase 6 Task 16: SCIM token lifecycle. The per-permission LIST/
        // CREATE/UPDATE/DELETE used to sit here too — deleted in Task 10
        // (see the removal note on the write-methods test above), along
        // with the Phase 7 posture GET/PUT pair further down this same list.
        "listScimTokens",
        "createScimToken",
        "revokeScimToken",
        "getScimHealth",
        "getIdentity",
        "getDirectory",
        // Phase 6 Task 16b: the two ADMIN READS the rule editor needs
        // (GET /v1/scim/groups, GET /v1/admin/permissions) — RuleDialog now
        // reads both, same purpose the deleted per-permission policy dialog
        // served. Both are GETs, so they move ONLY this exact-set backstop —
        // deliberately: the set is "every own property, regardless of name
        // or what it calls", which is what makes it catch a member added by
        // any mechanism.
        "listScimGroups",
        "listAdminPermissions",
        // Manual account sync: the admin status GET (not a verb-named write,
        // so it moves ONLY this backstop) and the POST, which is also in the
        // verb allowlist above.
        "getAccountSyncStatus",
        "createAccountSync",
        "postForm",
        // Task 11: approval workflows. `createWorkflow`/`updateWorkflow`/
        // `deleteWorkflow` also moved the verb allowlist above and their
        // respective transport tripwires (post 7->8, put 3->4 for
        // updateWorkflow alone, delete 3->4). `listWorkflows` and
        // `reorderWorkflows` move ONLY this exact-set backstop — neither
        // matches the write-verb regex — except `reorderWorkflows` ALSO
        // moves the `this.put` tripwire a second step (3->4->5, i.e. 3->5
        // overall for this commit), since it is a body-returning PUT reached
        // through the same `put` helper `updateWorkflow` uses, despite not
        // being verb-named. That is the arithmetic mismatch (allowlist +3,
        // this.put +2) the docblock above calls out explicitly.
        "listWorkflows",
        "createWorkflow",
        "updateWorkflow",
        "deleteWorkflow",
        "reorderWorkflows",
        // Task 9: the ordered ruleset admin API (GET/PUT /v1/rules).
        // `updateRuleset` also moves the verb allowlist above and the
        // `this.put` tripwire (5 -> 6). `getRuleset` moves ONLY this
        // exact-set backstop — it does not match the write-verb regex, same
        // as `listWorkflows`/`listScimGroups` above.
        "getRuleset",
        // Console roles: `updateConsoleRoles` also moves the verb allowlist
        // and the `this.put` tripwire (4 -> 5); `getConsoleRoles` (GET) moves
        // ONLY this exact-set backstop.
        "getConsoleRoles",
        "updateConsoleRoles",
        "updateRuleset",
        // AWS sandbox leases. The two POSTs also moved the verb allowlist and
        // the `this.post` tripwire above; the two GETs move ONLY this backstop.
        "getMySandbox",
        "listSandboxLeases",
        "createSandboxLease",
        "createSandboxExtension",
        // GitHub JIT web requests: the three GETs move only this backstop;
        // `createGitHubRequest` also moved the allowlist and `this.post`.
        "getGitHubIdentity",
        "listGitHubRepositories",
        "createGitHubRequest",
        "listMyGitHubRequests",
        // Team membership requests: a GET, so it moves only this backstop. Submitting
        // one goes through `createGitHubRequest`, so `this.post` does not move.
        "getGitHubTeams",
        // The rule editor's team list: another GET.
        "getGitHubTeamCatalog",
      ].sort(),
    );
  });

  it("loads no external asset or third-party origin", () => {
    const offenders = FILES.filter((f) =>
      // Comments and JSDoc links are allowed; see stripComments for why the
      // obvious line-comment regex silently disables this entire rule.
      EXTERNAL_ORIGIN.test(stripComments(f.text)),
    );
    expect(offenders.map((f) => f.path)).toEqual([]);
  });

  /**
   * The origin rule is worth nothing if it never sees the file type where
   * external assets actually live. `src/index.css` is the natural home for
   * `@import url(https://fonts.googleapis.com/…)` and `@font-face { src: url(…) }`,
   * and a ts/tsx-only walker cannot see it at all.
   */
  it("scans stylesheets too, not only TypeScript", () => {
    const paths = FILES.map((f) => f.path);
    expect(
      paths.some((p) => p.endsWith(".css")),
      "the walker reached no .css file — external assets enter via CSS more " +
        "often than via TypeScript, and a ts-only scan cannot see them",
    ).toBe(true);
  });

  /**
   * The same origin rule, over the files OUTSIDE `src/` — `web/index.html`,
   * `web/public/**` and `web/vite.config.ts`.
   *
   * `index.html` is the single most likely home for the violation this rule
   * exists to prevent: a Vite app acquires web fonts by way of
   * `<link href="https://fonts.googleapis.com/…">` in the document head, and
   * nothing in the `src/` walk can see it.
   */
  it("loads no external asset from index.html, public/, or the build config", () => {
    const offenders = ASSET_FILES.filter((f) => EXTERNAL_ORIGIN.test(stripComments(f.text)));
    expect(offenders.map((f) => f.path)).toEqual([]);
  });

  /**
   * NO INLINE `<script>` IN index.html. A PRODUCTION-ONLY defect class that
   * every other gate in this repo is structurally blind to.
   *
   * The edge CSP (infrastructure/terraform/spa.tf) sends `script-src 'self'`
   * with no `'unsafe-inline'` and no hash, so an inline script in the document
   * is silently refused by the browser — it is dead code the moment it ships.
   * This bit for real: the theme-bootstrap script that prevents a
   * wrong-theme first paint sat inline in index.html and never ran in
   * production, so every light-mode user got a dark first paint. Found only by
   * opening DevTools on the deployed site.
   *
   * WHY IT HAS TO BE A SOURCE RULE. Nothing else can catch it:
   *   - vitest and jsdom never evaluate index.html at all.
   *   - `e2e/flash.spec.ts` DOES sample the theme at first paint, and passed
   *     throughout — playwright serves the build through `vite preview`, which
   *     sends no CSP header, so the script it measures is one the browser only
   *     runs because the production header is absent.
   *   - a `grep dist/index.html` catches it once, by hand, and not again.
   * So the rule lives here, over SOURCE text, and runs in `make web-test`
   * without needing a build.
   *
   * The fix this rule protects is in vite.config.ts: a plugin emits the script
   * as a content-hashed file under `dist/assets/` and injects a plain
   * (non-module, non-deferred, therefore still pre-paint) `<script src>` tag.
   * Adding an inline script back here would silently break production again.
   */
  it("puts no inline script in index.html, which the edge CSP would refuse", () => {
    const html = ASSET_FILES.find((f) => f.path.endsWith("index.html"));
    expect(
      html,
      "index.html was not found — if it moved, repoint this guard; a guard that " +
        "greps a missing file reports no violations and proves nothing",
    ).toBeDefined();

    // Parse inertly so comments and script-like prose never become elements.
    const markup = new DOMParser().parseFromString(html!.text, "text/html");
    const inline = Array.from(markup.querySelectorAll("script:not([src])")).some(
      (script) => Boolean(script.textContent?.trim()),
    );
    expect(
      inline,
      "index.html contains an inline <script>. The edge CSP is `script-src " +
        "'self'` with no 'unsafe-inline' and no hash, so the browser will refuse " +
        "to run it in production while every local gate stays green. Emit it as a " +
        "hashed file under dist/assets/ from vite.config.ts and reference it with " +
        "a plain (non-module) <script src> tag instead — see the themeInit plugin.",
    ).toBe(false);
  });

  /**
   * The asset scan's OWN liveness check — the same defect class as the file
   * count floor above. A mistyped path or a glob that matches nothing yields an
   * empty list, and "no offenders among zero files" passes forever.
   *
   * Asserted on the RAW list, BEFORE the exemption is applied as a filter, so
   * `public/config.json` doubles as proof the `public/` walk actually recursed
   * into a real directory rather than returning nothing.
   */
  it("actually reaches the files outside src/ that it claims to scan", () => {
    const paths = ASSET_FILES.map((f) => f.path);
    for (const expected of ["index.html", "vite.config.ts", join("public", "config.json")]) {
      expect(
        paths.some((p) => p.endsWith(expected)),
        `the asset scan never reached ${expected} — a scan over zero files ` +
          "reports no violations and proves nothing",
      ).toBe(true);
    }
  });

  /**
   * The origin pattern's own discriminating power — the allowlist boundary and
   * the IP-literal branch, asserted directly.
   *
   * The two evasion shapes below both slipped through an earlier form of this
   * pattern, whose allowlist lookahead was an UNANCHORED prefix test.
   */
  describe("the origin pattern", () => {
    const detects = (src: string) => EXTERNAL_ORIGIN.test(src);

    it("catches a third-party host that merely STARTS with an allowlisted name", () => {
      expect(detects(`const x = "https://localhost.evil.com/a.js";`)).toBe(true);
      expect(detects(`const x = "https://api.test.evil.com/a.js";`)).toBe(true);
      expect(detects(`const x = "//oauth.test.evil.com/a.js";`)).toBe(true);
    });

    it("still exempts the genuinely allowlisted origins the fixtures name", () => {
      expect(detects(`const x = "http://localhost:8000";`)).toBe(false);
      expect(detects(`const x = "https://api.test/v1/grants";`)).toBe(false);
      expect(detects(`const x = "https://oauth.test/";`)).toBe(false);
    });

    /** A bare IP loads a remote asset too; `\.[a-z]{2,}` alone cannot match one. */
    it("catches a bare IP-literal origin", () => {
      expect(detects(`const x = "https://203.0.113.5/a.js";`)).toBe(true);
      expect(detects(`const x = "//198.51.100.7/x.png";`)).toBe(true);
    });

    it("catches the index.html font-link shape specifically", () => {
      expect(detects(`<link href="https://fonts.googleapis.com/css2?family=Inter">`)).toBe(true);
    });

    /** Tailwind's bare `@import` names no origin and must not be flagged. */
    it("does not flag an origin-less import", () => {
      expect(detects(`@import "tailwindcss";`)).toBe(false);
    });
  });

  /**
   * The stripper's own discriminating power, asserted directly rather than
   * inferred. Without these, a future "tidy up the regex" edit could restore
   * the blindness described in stripComments and every origin rule above would
   * keep passing, silently, forever.
   */
  describe("the comment stripper", () => {
    const detects = (src: string) => EXTERNAL_ORIGIN.test(stripComments(src));

    it("leaves a URL inside a single-line string visible to the scan", () => {
      expect(detects(`const x = "https://cdn.example.com/a.js";`)).toBe(true);
    });

    /**
     * The scheme-less form loads the identical remote asset. It is preceded by
     * a quote, so a stripper keyed only on `:` and `/` would delete it.
     */
    it("leaves a PROTOCOL-RELATIVE url visible to the scan", () => {
      expect(detects(`const x = "//cdn.example.com/a.js";`)).toBe(true);
    });

    it("leaves a CSS @import of a remote stylesheet visible to the scan", () => {
      expect(detects(`@import url("https://fonts.googleapis.com/css2?family=Inter");`)).toBe(true);
    });

    it("leaves a CSS @font-face remote src visible to the scan", () => {
      expect(detects(`@font-face { src: url(https://cdn.example.com/f.woff2); }`)).toBe(true);
    });

    it("still removes a real line comment", () => {
      expect(detects(`const x = 1; // see https://docs.example.com`)).toBe(false);
    });

    it("still removes a block comment", () => {
      expect(detects(`/** @see https://docs.example.com */\nconst x = 1;`)).toBe(false);
    });

    /** CSS has no `//` comments, so only the block strip applies there. */
    it("still removes a CSS block comment", () => {
      expect(detects(`/* see https://docs.example.com */\nbody { color: red; }`)).toBe(false);
    });
  });

  it("reads no environment-specific value from build-time env", () => {
    const offenders = FILES.filter((f) => /import\.meta\.env\.VITE_/.test(f.text));
    expect(offenders.map((f) => f.path)).toEqual([]);
  });

  it("formats every rendered timestamp through the time helpers", () => {
    const offenders = FILES.filter(
      (f) =>
        !f.path.endsWith(join("lib", "time.ts")) &&
        /new Intl\.(DateTime|RelativeTime)Format/.test(f.text),
    );
    expect(offenders.map((f) => f.path)).toEqual([]);
  });
});
