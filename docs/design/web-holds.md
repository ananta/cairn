# Web holds: a person approves what an agent submits to a site

Browser and computer-use agents act on sites a list of tools can't cover. Their consequential actions (booking, posting, sending a message, changing a setting) are requests that send data to a site. A workspace made with web rules has those requests held at its proxy, the way held tool calls are held at the MCP gateway ([mcp-holds.md](mcp-holds.md)).

## What a workspace gets

```json
{"egress": ["web"], "web": {"hold": true, "drop": ["*.google-analytics.com"], "allow": []}}
```

- **`"web"` on the allow-list:** any site, on the web ports, through the workspace's proxy only.
  - Any name resolves, but no address is opened for a direct connection.
  - The proxy's dialer still refuses the host's own and internal addresses.
  - A secret or credential can't name `"web"` as a host: a secret always names where it may go.
- **`hold`:** every request that sends data (any method but GET, HEAD and OPTIONS) waits for a person.
  - The proxy records the request **exactly as it will be sent** (method, address, headers with placeholders, body) and saves the workspace.
  - The browser gets a 202 page at once saying it waits for approval, with a `Cairn-Hold` header.
  - The same request again is the same hold.
- **The card** (the hold's `arguments`) shows the method, the full address, form or JSON fields, file names and sizes, and a SHA-256 of the body.
  - Fields that look like passwords, tokens or one-time codes show only their length.
  - The recorded request, cookies included, is never in the API's answers.
- **Approval sends that request, once.**
  - The hold moves to `sending` before anything leaves, so a second approval or an engine that dies mid-send can't send it again.
  - Secrets are swapped in at send time, for allowed hosts only.
  - Outcomes:
    - Below 400: `done`.
    - 4xx: `failed`.
    - 5xx, or a connection that broke after it opened: `unknown`, never retried.
    - A connection that never opened: `failed`.
  - `result` keeps the status, any `Location`, and the start of a text answer.
- **What is held and what is blocked.** Measured on 12 popular sites, page loads alone posted 129 times: ad auctions, analytics, bot checks, app calls. A card for each would bury the person. So:
  - **Form submissions** (the browser marks them `Sec-Fetch-Mode: navigate`) and **programs** (curl, scripts: no `Sec-Fetch` marks) are held: these are acts.
  - **A page's background requests** that send data (fetch and XHR, marked with any other `Sec-Fetch-Mode`) are **blocked** by default: not sent, answered 403 with a `Cairn-Blocked` header, recorded as `web_blocked`, no card. `background: "hold"` makes them cards instead. A site the person allows takes them all.
  - A forged mark can only get a request blocked, never sent.
- **Git fetches pass** (a POST to `…/git-upload-pack` with git's content type): cloning and pulling are reads. They carry only the commit IDs git wants and has, so they leak about as little as a page load's address. Pushes (`git-receive-pack`) stay held.
- **`allow`:** sites whose submissions go without asking.
- **`quiet`:** beacons are never sent and make no card. These are `navigator.sendBeacon`, hyperlink pings, and anything the browser marks `Sec-Fetch-Mode: no-cors` with an empty `Sec-Fetch-Dest`. They're recognised only by the browser's own marks, never by guessing from a path, so a real submission is never dropped while the agent is told it worked. A program that forges the marks only gets its own request dropped.
- **`drop`:** sites whose submissions are never sent and make no card (trackers, analytics). They're recorded as `web_dropped`.
- **`person_until`:** a person is at the wheel, signing in for example. Their submissions pass and are recorded as `web_person`. At most 30 minutes at a time; the agent can't set it.
- **Card numbers never leave.** A body or query containing a 13 to 19 digit number that passes the Luhn check is refused (`web_refused`), whatever the rules and whoever is at the wheel.

`PUT /v1/workspaces/{id}/web` replaces the rules. The running proxy uses them from its next request. A workspace made without web rules can't gain them later, because its traffic isn't routed through a proxy that could hold it.

## What it does not cover

- **Data in a page load's address.** A GET can carry data in its query string, and isn't held, or browsing would stop. It's logged when the workspace has secrets; capping it is future work.
- **Answers to the replayed request don't reach the browser.** After an approval the agent reloads to see the new state. A sign-in by form submission therefore needs a person at the wheel or an allowed site.
- **WebSockets** after the handshake (which is a GET) aren't held.
- **Approval fatigue.** Sites post telemetry; `drop` exists so those don't become cards. Measure the cards a real task makes before relying on it.

## Release notes

- New: `"web"` on a workspace's allow-list lets it reach any site through its proxy only.
- New: web rules hold a workspace's submissions to sites until a person approves. Each approval sends the exact request once. Card numbers never leave.
