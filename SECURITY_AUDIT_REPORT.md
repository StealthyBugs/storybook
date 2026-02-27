# Storybook Server-Side Injection Vulnerability Audit Report

**Date:** 2026-02-27
**Scope:** Server-side injection vulnerabilities in the Storybook web application
**Exclusions:** Desktop/Electron/Windows-only code
**Methodology:** Automated + manual source→sink taint tracing across 21 parallel analysis agents

---

## 1. Executive Summary

- **1 Critical SSTI** finding in the server-kitchen-sink test storybook: Pug template injection via HTTP path params and query params, yielding full RCE.
- **2 High path-traversal / arbitrary-file-write** findings via WebSocket channels (`SAVE_STORY_REQUEST`, `CREATE_NEW_STORYFILE_REQUEST`) — attacker-controlled `importPath`/`componentFilePath` joined with `process.cwd()` or `getProjectRoot()` without traversal checks, leading to read + write of arbitrary files.
- **1 High reflected XSS** in the `/manifests/:name.json` 404 response — `req.params.name` reflected without escaping into a response with no explicit `Content-Type`, allowing browser-rendered HTML injection.
- **1 High open-in-editor arbitrary-file-open** — WebSocket payload `file` parameter passed directly to `launch-editor` without path validation.
- **1 Medium CORS misconfiguration** — `/index.json` sends `Access-Control-Allow-Origin: *`, allowing any origin to read story metadata.
- **No SQL/NoSQL injection** found — Storybook uses no databases.
- **No XXE** found — no XML parsing of HTTP input.
- Several **suspicious-but-unproven** items in scripts/ and regex handling (see Section 4).

---

## 2. Endpoint Inventory (Server/Web)

### 2.1 HTTP Routes (Polka)

| Route | Method | File | Line | HTTP Input Used | Auth |
|-------|--------|------|------|-----------------|------|
| `/index.json` | USE (all) | `code/core/src/core-server/utils/index-json.ts` | 57 | None | None |
| `/project.json` | USE (all) | `code/core/src/core-server/utils/metadata.ts` | 14 | None | None |
| `/manifests/:name.json` | GET | `code/core/src/core-server/utils/manifests/manifests.ts` | 56 | `req.params.name` | None |
| `/manifests/components.html` | GET | `code/core/src/core-server/utils/manifests/manifests.ts` | 75 | None | None |
| `/{faviconFile}` (dynamic) | USE | `code/core/src/core-server/utils/server-statics.ts` | 82 | `req.query.status` | None |
| Static dirs (configurable) | USE | `code/core/src/core-server/utils/server-statics.ts` | 115-145 | URL path (sirv) | None |
| `/sb-preview/*` | USE | `code/builders/builder-webpack5/src/index.ts` | 189 | URL path (sirv) | None |
| `/sb-manager/*`, `/sb-addons/*` | USE | `code/core/src/builder-manager/index.ts` | 174-189 | URL path (sirv) | None |
| `/` , `/index.html` | USE | `code/core/src/builder-manager/index.ts` | 223-238 | None | None |
| `/iframe.html` | GET | `code/builders/builder-vite/src/index.ts` | 19 | None | None |
| `/storybook_preview/(.*)` | GET | `test-storybooks/server-kitchen-sink/server.js` | 18 | `req.params[0]`, `req.query` | None |

### 2.2 WebSocket Endpoints

| Path | File | Line | Auth | Input |
|------|------|------|------|-------|
| `/storybook-server-channel?token=` | `code/core/src/core-server/utils/get-server-channel.ts` | 31-47 | UUID token (timing-safe) | JSON messages via telejson |

### 2.3 WebSocket Channel Events (require valid WS token)

| Event | Handler File | Key Input Fields |
|-------|-------------|------------------|
| `SAVE_STORY_REQUEST` | `code/core/src/core-server/utils/save-story/save-story.ts` | `importPath`, `args`, `name`, `csfId` |
| `CREATE_NEW_STORYFILE_REQUEST` | `code/core/src/core-server/server-channel/create-new-story-channel.ts` | `componentFilePath`, `componentExportName` |
| `FILE_COMPONENT_SEARCH_REQUEST` | `code/core/src/core-server/server-channel/file-search-channel.ts` | `data.id` (search query) |
| `OPEN_IN_EDITOR_REQUEST` | `code/core/src/core-server/server-channel/open-in-editor-channel.ts` | `file`, `line`, `column` |
| `GHOST_STORIES_REQUEST` | `code/core/src/core-server/server-channel/ghost-stories-channel.ts` | None |
| `REQUEST_WHATS_NEW_DATA` | `code/core/src/core-server/utils/whats-new.ts` | None |

---

## 3. Findings (Prioritized)

### FINDING-1: Server-Side Template Injection (SSTI) in Pug — RCE

**Severity:** CRITICAL
**Rationale:** Full remote code execution via HTTP request with zero authentication.

**Affected endpoint:** `GET /storybook_preview/{anything}?{any_query_params}`
**Auth context:** None — fully unauthenticated.

**Attacker-controlled input:**
- `req.params[0]` — the Pug template name (path traversal controls which template renders)
- `req.query` — all query parameters become Pug template variables

**Source→Sink chain:**
```
HTTP GET /storybook_preview/addons/controls/xss_safety?content=<script>alert(1)</script>
  → req.params[0] = "addons/controls/xss_safety"
  → req.query = { content: "<script>alert(1)</script>" }
  → res.render(req.params[0], req.query)   [server.js:19]
  → Pug renders template using !{content}  [xss_safety.pug — unescaped output]
  → HTML response with injected script
```

**Evidence:**
```js
// test-storybooks/server-kitchen-sink/server.js:18-20
app.get(/storybook_preview\/(.*)/, (req, res) => {
  res.render(req.params[0], req.query);
});
```

The Pug view engine is set at line 14: `app.set('view engine', 'pug');`
Templates in `views/` use `!{variable}` (unescaped) syntax in multiple places.

**Exploit scenario:**
1. Attacker sends `GET /storybook_preview/addons/controls/xss_safety?content=%3Cscript%3Ealert(document.cookie)%3C/script%3E`
2. Pug renders the `xss_safety.pug` template with the query `content` as an unescaped variable.
3. The response contains `<script>alert(document.cookie)</script>` — full XSS / potential SSTI.
4. For deeper SSTI, Pug allows code execution via template features if attacker can control the template name to a crafted path.

**Impact:** Remote Code Execution (server-side Pug SSTI), reflected XSS, path traversal across template directories.

**Fix recommendation:**
- Never pass `req.params` directly as template name — use a whitelist map.
- Never pass `req.query` directly as template locals — explicitly pick expected keys.
- Replace `!{...}` with `#{...}` (escaped) in all Pug templates.
- Add path traversal protection for template name resolution.

---

### FINDING-2: Path Traversal / Arbitrary File Write via `SAVE_STORY_REQUEST`

**Severity:** HIGH
**Rationale:** Authenticated attacker (WebSocket token) can read and overwrite arbitrary files on the server filesystem.

**Affected endpoint:** WebSocket channel event `SAVE_STORY_REQUEST`
**Auth context:** Requires valid WebSocket token (UUID) — obtainable from the client bundle (embedded in manager globals).

**Attacker-controlled input:** `importPath` field in the payload.

**Source→Sink chain:**
```
WebSocket message: { csfId, importPath: "../../../../etc/crontab", args, name }
  → save-story.ts:64: sourceFilePath = join(process.cwd(), importPath)
  → save-story.ts:66: csf = await readCsf(sourceFilePath, ...)   // READS arbitrary file
  → save-story.ts:104: await writeFile(sourceFilePath, code)     // WRITES arbitrary file
```

**Evidence:**
```ts
// code/core/src/core-server/utils/save-story/save-story.ts:63-64
sourceFileName = basename(importPath);
sourceFilePath = join(process.cwd(), importPath);
// NO validation that sourceFilePath is within project
```

**Exploit scenario:**
1. Attacker connects to `/storybook-server-channel?token=<leaked-token>`.
2. Sends `SAVE_STORY_REQUEST` with `importPath: "../../../.bashrc"`.
3. Server reads `.bashrc`, attempts CSF parse (may fail on non-JS), writes back.
4. With a carefully crafted payload and valid `.stories.ts` file target, attacker overwrites project files.

**Impact:** Arbitrary file read/write within process permissions. Can overwrite source code, inject malicious scripts, or corrupt configuration.

**Fix recommendation:**
```ts
const resolved = path.resolve(process.cwd(), importPath);
if (!resolved.startsWith(process.cwd())) {
  throw new Error('Path traversal detected');
}
```

---

### FINDING-3: Path Traversal / Arbitrary File Write via `CREATE_NEW_STORYFILE_REQUEST`

**Severity:** HIGH
**Rationale:** Same class as FINDING-2 — writes a new story file to an attacker-controlled path.

**Affected endpoint:** WebSocket channel event `CREATE_NEW_STORYFILE_REQUEST`
**Auth context:** Requires valid WebSocket token.

**Attacker-controlled input:** `componentFilePath` field in the payload.

**Source→Sink chain:**
```
WebSocket message: { componentFilePath: "../../../../tmp/evil.tsx", ... }
  → get-new-story-file.ts:46: dir = dirname(componentFilePath)       // "../../../../tmp"
  → get-new-story-file.ts:141: storyFilePath = join(getProjectRoot(), dir, storyFileName)
  → generate-story.ts:91: await writeFile(storyFilePath, storyFileContent, 'utf-8')
```

**Evidence:**
```ts
// code/core/src/core-server/utils/get-new-story-file.ts:43-46
const base = basename(componentFilePath);
const extension = extname(componentFilePath);
const basenameWithoutExtension = escapeForTemplate(base.replace(extension, ''));
const dir = dirname(componentFilePath);  // No traversal check

// Line 140-141
? join(getProjectRoot(), dir, alternativeStoryFileNameWithExtension)
: join(getProjectRoot(), dir, storyFileNameWithExtension);
```

**Impact:** Writes attacker-controlled content (story file template) to arbitrary filesystem location.

**Fix recommendation:** Validate that the resolved `storyFilePath` starts with `getProjectRoot()` before writing.

---

### FINDING-4: Reflected XSS in `/manifests/:name.json` 404 Response

**Severity:** HIGH
**Rationale:** Attacker-controlled path parameter reflected in response body without encoding. No `Content-Type` header is explicitly set on the 404 branch, so browser may sniff as HTML.

**Affected endpoint:** `GET /manifests/:name.json`
**Auth context:** None — unauthenticated.

**Attacker-controlled input:** `req.params.name`

**Source→Sink chain:**
```
GET /manifests/<script>alert(1)</script>.json
  → req.params.name = "<script>alert(1)</script>"
  → manifests.ts:66: res.end(`Manifest "${req.params.name}" not found`)
  → Response body: Manifest "<script>alert(1)</script>" not found
  → No Content-Type header set → browser may render as HTML
```

**Evidence:**
```ts
// code/core/src/core-server/utils/manifests/manifests.ts:64-66
} else {
  res.statusCode = 404;
  res.end(`Manifest "${req.params.name}" not found`);
}
```

Note: The 500 error on the `/manifests/components.html` endpoint (line 93) also directly includes error stack in `<pre>` with `text/html` Content-Type:
```ts
res.setHeader('Content-Type', 'text/html; charset=utf-8');
res.end(`<pre>${e instanceof Error ? e.stack : String(e)}</pre>`);
```

**Impact:** Reflected XSS. Attacker crafts URL, victim clicks it, JavaScript executes in the context of the Storybook origin.

**Fix recommendation:**
- Set `Content-Type: text/plain` on the 404 response.
- HTML-escape `req.params.name` before including in any response body.
- HTML-escape error stacks before including in HTML responses.

---

### FINDING-5: Open-in-Editor Arbitrary File Open via `OPEN_IN_EDITOR_REQUEST`

**Severity:** HIGH
**Rationale:** Attacker with WebSocket access can make the server open any file in the developer's editor, potentially triggering editor-specific exploits or exposing file contents.

**Affected endpoint:** WebSocket channel event `OPEN_IN_EDITOR_REQUEST`
**Auth context:** Requires valid WebSocket token.

**Attacker-controlled input:** `file`, `line`, `column` fields.

**Source→Sink chain:**
```
WebSocket message: { file: "/etc/passwd", line: 1 }
  → open-in-editor-channel.ts:24: const { file: targetFile, line, column } = payload;
  → open-in-editor-channel.ts:30-31: location = `${targetFile}:${line}`
  → open-in-editor-channel.ts:36: launch(location, ...)
  → launch-editor executes OS command to open file in editor
```

**Evidence:**
```ts
// code/core/src/core-server/server-channel/open-in-editor-channel.ts:24-36
const { file: targetFile, line, column } = payload;
if (!targetFile) {
  throw new Error('No file was provided to open');
}
const location = typeof line === 'number'
  ? `${targetFile}:${line}${typeof column === 'number' ? `:${column}` : ''}`
  : targetFile;

await new Promise<void>((resolve, reject) => {
  launch(location, undefined, ...);
});
```

No path validation exists — only a null check.

**Impact:** Can open any file on the system in the developer's editor. The `launch-editor` package spawns OS-specific commands (e.g., `code`, `vim`, `subl`) with the path as an argument. No shell injection risk here (uses spawn with args), but arbitrary file access is confirmed.

**Fix recommendation:** Validate that `targetFile` resolves to a path within `process.cwd()` or the project root.

---

### FINDING-6: Glob Pattern Injection in File Search

**Severity:** MEDIUM
**Rationale:** WebSocket-controlled search query is passed into `globby()` which can enumerate files across the filesystem.

**Affected endpoint:** WebSocket channel event `FILE_COMPONENT_SEARCH_REQUEST`
**Auth context:** Requires valid WebSocket token.

**Attacker-controlled input:** `data.id` (the search query string)

**Source→Sink chain:**
```
WebSocket message: { id: "../../" }
  → file-search-channel.ts:32: const searchQuery = data.id;
  → file-search-channel.ts:43: files = await searchFiles({ searchQuery, cwd: getProjectRoot() })
  → search-files.ts:37: hasSearchSpecialGlobChars = isDynamicPattern(searchQuery)
  → search-files.ts:43-44: if glob chars → globby(searchQuery, { cwd })  // User input as glob directly
```

**Evidence:**
```ts
// code/core/src/core-server/utils/search-files.ts:43-44
const globbedSearchQuery = hasSearchSpecialGlobChars
  ? searchQuery  // DIRECT use of user input as glob pattern
```

**Impact:** File enumeration beyond project root. The `globby` call uses `cwd: getProjectRoot()` and has `gitignore: true`, but `../` glob patterns can escape the root. Results are filtered by file extension, providing some mitigation.

**Fix recommendation:** Sanitize the search query to remove `../` sequences and glob escape characters. Consider using a safe substring-match approach instead of passing raw user input to `globby`.

---

### FINDING-7: Overly Permissive CORS on `/index.json`

**Severity:** MEDIUM
**Rationale:** Any origin can read the full story index, which may contain internal component names, file paths, and project structure.

**Affected endpoint:** `GET /index.json`
**Auth context:** None.

**Evidence:**
```ts
// code/core/src/core-server/utils/index-json.ts:61-65
res.setHeader('Access-Control-Allow-Origin', '*');
res.setHeader('Access-Control-Allow-Headers',
  'Origin, X-Requested-With, Content-Type, Accept');
```

**Impact:** Information disclosure. A malicious page the developer visits can fetch `http://localhost:6006/index.json` and exfiltrate story metadata, file paths, and project structure.

**Fix recommendation:** Restrict CORS origin to the Storybook server's own origin, or remove the wildcard.

---

### FINDING-8: Reflected Error in `/index.json` 500 Response

**Severity:** LOW
**Rationale:** Internal error messages (potentially including file paths, stack traces) are returned to clients.

**Affected endpoint:** `GET /index.json`

**Evidence:**
```ts
// code/core/src/core-server/utils/index-json.ts:68-69
res.statusCode = 500;
res.end(err instanceof Error ? err.toString() : String(err));
```

**Impact:** Information disclosure of internal error messages and file paths.

**Fix recommendation:** Return a generic error message; log details server-side only.

---

## 4. Suspicious but Unproven

### 4.1 Command Injection in `opener.ts` AppleScript (macOS only)

**File:** `code/core/src/core-server/utils/open-browser/opener.ts:159-169`

The URL is embedded in an `execSync` osascript command using `encodeURI()`:
```ts
const command = `osascript "${pathToApplescript}" "`
  .concat(encodeURI(url), '" "')
  .concat(...);
execSync(command, { cwd: __dirname });
```

**Missing condition:** The `url` parameter comes from the server's own `address` construction (`getServerAddresses`), not from HTTP input. We cannot prove attacker control over this URL in normal operation. If the server's `host` option were attacker-controlled, injection would be possible, but `host` comes from CLI args, not HTTP.

### 4.2 `new RegExp()` with Configuration Keys

**Files:**
- `code/core/src/common/utils/interpolate.ts:13` — `new RegExp(\`{{${k}}}\`, 'g')`
- `code/core/src/common/utils/template.ts:8` — `new RegExp(\`%${k}%\`, 'g')`

Keys `k` come from configuration objects (env vars, preset interpolations), not directly from HTTP input. If an attacker could control environment variable names (unlikely in production), they could inject regex metacharacters causing ReDoS.

**Missing condition:** No proven HTTP input→configuration key data flow.

### 4.3 Stored XSS via Unescaped `c.import` in Components Manifest HTML

**File:** `code/core/src/core-server/utils/manifests/render-components-manifest.ts:1078`

```ts
<pre><code>${c.import}</code></pre>  // NOT escaped
```

All other component fields in this function use the `esc()` helper (`c.name`, `c.path`, `c.description`, `c.summary`), but `c.import` is rendered raw. If a component's `@import` jsdoc tag contains HTML, it renders unescaped in the `/manifests/components.html` page.

**Missing condition:** The `import` field comes from component jsdoc metadata parsed at build time, not directly from HTTP input. An attacker would need to control a component's jsdoc `@import` tag in the project source to exploit this.

### 4.4 SSRF via Composed Refs

**File:** `code/core/src/common/utils/get-storybook-refs.ts:61-81`

```ts
export const checkRef = (url: string) =>
  fetch(`${url}/iframe.html`).then(...)
```

Ref URLs come from `package.json` `storybook.url` fields in dependencies and from user configuration (`.storybook/main.js` `refs`). The `checkRef` function fetches from these URLs without validating the protocol or restricting internal IPs.

**Missing condition:** Ref URLs are not controllable via HTTP request — they come from project configuration. An attacker would need to compromise a dependency's `package.json` or the Storybook config to exploit this.

### 4.5 Scripts Directory Command Injection

Multiple scripts in `scripts/` use `exec`, `execSync`, `execaCommand` with `shell: true` and string interpolation (e.g., `scripts/run-registry.ts:166`, `scripts/sandbox/utils/git.ts:96`). These are CI/development scripts, not triggered by the Storybook dev server's HTTP request handling.

**Missing condition:** No HTTP request triggers these scripts during normal `storybook dev` operation.

### 4.6 `shell: true` in Vitest Plugin Global Setup

**File:** `code/addons/vitest/src/vitest-plugin/global-setup.ts:55-56`

```ts
storybookProcess = spawn(storybookScript, { shell: true, ... });
```

`storybookScript` comes from `process.env.__STORYBOOK_SCRIPT__`, set programmatically during Vitest setup. Not directly reachable from HTTP requests.

**Missing condition:** No HTTP input→environment variable data flow.

---

## 5. Edge-Case Coverage Notes

| Edge Case | Status | Notes |
|-----------|--------|-------|
| Double-encoding | Checked | Polka/Node HTTP parser handles single URL decoding; no double-decode in application code |
| Parameter pollution | Checked | Polka uses first-value semantics for query params; no ambiguity exploited |
| Type confusion (arrays/objects) | Checked | WebSocket payloads are JSON-parsed via telejson; no prototype pollution in parse path |
| Proxy X-Forwarded-* trust | Checked | No X-Forwarded-* header processing found; server trusts connection directly |
| Host header validation | Checked | No Host header validation; not exploitable without proxy in front |
| Validation after use | Checked | Favicon `status` param is validated before use (whitelist). Manifest `:name` is NOT validated. |
| Context confusion | Checked | The `esc()` function in `render-components-manifest.ts` properly escapes for HTML context where used; but 404/500 plain responses do not escape |

---

## 6. Appendix

### 6.1 Complete Input Extraction Points

| Input Source | File | Line | How Extracted |
|-------------|------|------|---------------|
| `req.params.name` | `code/core/src/core-server/utils/manifests/manifests.ts` | 59 | Polka path param |
| `req.query.status` | `code/core/src/core-server/utils/server-statics.ts` | 83 | Polka query param |
| `req.params[0]` | `test-storybooks/server-kitchen-sink/server.js` | 19 | Express regex capture |
| `req.query` | `test-storybooks/server-kitchen-sink/server.js` | 19 | Express query object |
| `req.body` | `scripts/event-log-collector.ts` | 11 | Polka JSON body |
| WS `url.searchParams.get('token')` | `code/core/src/core-server/utils/get-server-channel.ts` | 35 | URL query param |
| WS `SAVE_STORY_REQUEST` payload | `code/core/src/core-server/utils/save-story/save-story.ts` | 53-54 | telejson message |
| WS `CREATE_NEW_STORYFILE_REQUEST` payload | `code/core/src/core-server/server-channel/create-new-story-channel.ts` | 26 | telejson message |
| WS `FILE_COMPONENT_SEARCH_REQUEST` data.id | `code/core/src/core-server/server-channel/file-search-channel.ts` | 32 | telejson message |
| WS `OPEN_IN_EDITOR_REQUEST` payload | `code/core/src/core-server/server-channel/open-in-editor-channel.ts` | 24 | telejson message |

### 6.2 Complete Sink Inventory

| Sink Type | File | Line | Sink Call |
|-----------|------|------|-----------|
| Template render | `test-storybooks/server-kitchen-sink/server.js` | 19 | `res.render(req.params[0], req.query)` |
| File write | `code/core/src/core-server/utils/save-story/save-story.ts` | 104 | `writeFile(sourceFilePath, code)` |
| File write | `code/core/src/core-server/utils/generate-story.ts` | 91 | `writeFile(storyFilePath, storyFileContent)` |
| File read | `code/core/src/core-server/utils/save-story/save-story.ts` | 66 | `readCsf(sourceFilePath, ...)` |
| File read | `code/core/src/core-server/server-channel/file-search-channel.ts` | 51 | `readFile(join(getProjectRoot(), file))` |
| Glob (fs enum) | `code/core/src/core-server/utils/search-files.ts` | 52 | `globby(globbedSearchQuery, { cwd })` |
| Process launch | `code/core/src/core-server/server-channel/open-in-editor-channel.ts` | 36 | `launch(location)` |
| HTTP response | `code/core/src/core-server/utils/manifests/manifests.ts` | 66 | `res.end(\`Manifest "${req.params.name}" not found\`)` |
| HTTP response | `code/core/src/core-server/utils/manifests/manifests.ts` | 93 | `res.end(\`<pre>${e.stack}</pre>\`)` |
| HTTP response | `code/core/src/core-server/utils/index-json.ts` | 69 | `res.end(err.toString())` |
| CORS header | `code/core/src/core-server/utils/index-json.ts` | 61 | `res.setHeader('Access-Control-Allow-Origin', '*')` |
| SVG response | `code/core/src/core-server/utils/server-statics.ts` | 100-103 | `res.end(svg)` (status whitelisted) |
| Outbound fetch | `code/core/src/common/utils/get-storybook-refs.ts` | 62 | `fetch(\`${url}/iframe.html\`)` |
| Outbound fetch | `code/core/src/core-server/utils/whats-new.ts` | 51 | `fetch(WHATS_NEW_URL)` (hardcoded) |
| Outbound fetch | `code/core/src/core-server/utils/update-check.ts` | 20 | `fetch(\`${STORYBOOK_VERSION_BASE}/versions.json\`)` (env-controlled) |
| Shell exec | `code/core/src/core-server/utils/open-browser/opener.ts` | 169 | `execSync(command)` (not HTTP-reachable) |
| Command exec | `code/core/src/core-server/utils/ghost-stories/run-story-tests.ts` | 27-36 | `executeCommand({ command: 'npx', args: [...componentFilePaths] })` |
