# Frontend milestone 7: a smaller image, browser tests and accessibility checks

## What we built

- **A smaller dashboard image.** Next.js now builds a *standalone* server
  (`output: "standalone"`), and the Docker image ships only that server and
  the few dependency files it uses, instead of the whole `node_modules`
  folder (about 65 MB instead of about 840 MB of dependencies). `npm start`
  runs the same standalone server, so local runs match the container.
- **Browser end-to-end tests** with Playwright, run in CI on every pull
  request. They start the built dashboard in mock mode and click through it as
  an analyst would: filter and search the alert queue, open an alert, add a
  note to an incident, change its status, start an investigation and watch it
  stream live until the report appears, approve an action, look up a CVE and
  search the knowledge base. They also open every screen in the sidebar.
- **Automated accessibility checks** with axe-core on seven key screens. They
  led to real fixes: lighter secondary text and a darker button colour for
  WCAG AA contrast, no faded rows, chart bars that screen readers can read,
  and filter links that use valid ARIA.
- **A real bug found by the browser tests**: in a production build, a new
  investigation started in mock mode never went live. See "The bug the
  browser tests caught" below.

## Key ideas

### Standalone output and multi-stage Docker builds

`next build` normally expects `node_modules` to be present at run time. With
`output: "standalone"`, Next.js traces which files the server really loads
and copies just those into `.next/standalone`, with a small `server.js`.

The Dockerfile has three stages:

1. **deps**: `npm ci` installs everything, including build tools.
2. **build**: `npm run build` produces the standalone folder.
3. **runtime**: a clean `node:22-alpine` gets only `.next/standalone`,
   `.next/static` (CSS and JavaScript for the browser) and `public`, runs as
   the unprivileged `node` user and starts `node server.js`.

Build tools, test libraries and source files never reach the final image, so
it is smaller, starts faster and has less inside that could be attacked.
The static folders are copied separately because the standalone server
doesn't include them (Next.js expects them to be served by a CDN in large
deployments).

### Unit tests versus end-to-end tests

The 91 Vitest tests check pieces in isolation: a filter function, a
component's output, a Server Action's validation. They are fast and point
straight at the broken piece, but can't show that the pieces work together in
a real browser.

The Playwright tests drive real Chromium against the real built server. They
catch what unit tests can't: a Server Action that never refreshes the page, a
live stream that never connects, a link to the wrong URL. They are slower,
so there are only a dozen, covering the main analyst journeys. This is the
"testing pyramid": many small tests, a few large ones.

Good end-to-end tests find elements the way a person does, by role and label
(`getByRole("button", { name: "Approve" })`, `getByLabel("Target IP")`), not
by CSS classes. That also checks accessibility: if a test can't find the
button by its name, a screen reader user can't either.

### Waiting, not sleeping

The live investigation test doesn't sleep for a fixed time. It waits for the
step counter to appear, then for "Risk score", with generous timeouts.
Playwright re-checks until the condition holds, so the test is as fast as the
app and doesn't break on a slow CI machine.

### Tests that share state

The mock store used to live in the server process, so tests that changed data
(a note, an approval) affected later tests. The suite runs in order on one
worker, and each test is written to work whatever ran before. Since demo
changes moved into a cookie (see below), each test also starts clean, because
Playwright gives every test a new browser context with no cookies.

### The bug the browser tests caught

The first CI run failed the live-investigation test: the page opened, but no
steps ever arrived. Every unit test passed. The cause: Next.js loaded the mock
module twice in the production server, once for pages and Server Actions and
once for the Route Handler that streams events. Each copy had its own
in-memory store, so the stream asked a store that had never heard of the new
investigation and answered 404.

The first fix kept one store per process on `globalThis`. It only affected
mock mode: with the real backend, both sides ask the same API. This is the
kind of integration problem only an end-to-end test in a production-like
build can catch.

### The same bug, one level up: serverless hosting

One store per process works in Docker, where there is one process. A
serverless host such as Vercel runs the app as functions: the events stream is
built as a separate function from the pages, and more than one copy of a
function can run at once. Memory is not shared between them, so a started
investigation or an approval could disappear on the next request.

The fix is to keep no state on the server (`lib/api/mock/session.ts`). Each
change is appended to a small log in the visitor's cookie, and each request
rebuilds the store by replaying that log over the fixtures. The replay is
deterministic (same log in, same store out), so any process can answer. It
also means visitors to a public demo never see each other's notes. The cost:
a cookie holds about 4 KB, so the oldest changes are forgotten when it fills
up. A real multi-user app would use a shared database, as the backend does.

### Accessibility, automated and not

axe-core checks rules from WCAG (the Web Content Accessibility Guidelines):
form fields need labels, text needs enough contrast against its background,
ARIA attributes must be valid. Fixes this milestone made:

- secondary text was 4.2:1 against the panels; WCAG AA needs 4.5:1 for
  small text, so it was lightened (now about 6:1);
- white text on the bright blue button was about 2.8:1; the button is now a
  darker blue (5.9:1), and the green Approve button darker too;
- closed alerts were faded with opacity, which also faded their text below
  the contrast limit; they now use the secondary text colour instead;
- the chart's bars were keyboard-focusable but hidden from screen readers.
  Each bar now has a label like "Wed 07: 7 alerts";
- filter links used `aria-pressed`, which is only valid on buttons. Links now
  mark the active filter with `aria-current`. axe flagged this one.

Automated checks find perhaps a third of real problems. Using the screens
with only a keyboard, and with a screen reader, is still worth doing by hand.

## Files

| File | Responsibility |
| --- | --- |
| `frontend/next.config.ts` | `output: "standalone"` |
| `frontend/Dockerfile` | Three-stage build, standalone runtime |
| `frontend/scripts/start-standalone.mjs` | `npm start`: copy static files, run `server.js` |
| `frontend/playwright.config.ts` | Starts the standalone server in mock mode for the tests |
| `frontend/e2e/*.spec.ts` | Journeys and accessibility checks |
| `.github/workflows/ci.yml` | New "Frontend browser tests" job (report kept on failure) |
| `frontend/src/app/globals.css` | Contrast fixes |

## Commands

```shell
cd frontend
npm run build
npx playwright install chromium   # once
npm run test:e2e                  # starts the server itself
npx playwright test --ui          # watch the tests click through, step by step
docker build -t sentinelx-frontend .
```

## Tests

CI runs the Playwright suite on every pull request; when a test fails, the
HTML report with traces and screenshots is kept as a downloadable artifact.
The "Full stack in Docker Compose" job builds this image and runs the smoke
test against it.

I couldn't run a browser or Docker on the machine I worked on, so the first
real run of these tests was in CI. That run passed 16 of 19 and found the
three problems described above. After the fixes, all browser tests,
accessibility checks and the Compose stack with the new image pass in CI.

## Knowledge check

1. What does `output: "standalone"` change, and why does the image need the
   static folder copied separately?
2. When would you write a Playwright test instead of a Vitest test?
3. Why do the tests find buttons by their accessible name?
4. Why did fading closed rows with opacity break accessibility?

## Definition of done

The image builds from the standalone output and the Compose stack stays
green; the browser tests and accessibility checks pass in CI.
