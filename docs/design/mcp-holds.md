# Held tool calls: a person approves before the call goes out

Status: built in the engine, the API and the Go client (`Holds`, `ApproveHold`, `DenyHold`, `DropHolds`); scenarios G5.11.8 and G5.11.9. No CLI or SDK support yet.

A server in a workspace's `mcp` list may name tools in `hold` (`["*"]`: all). A call to one is not forwarded: the gateway takes a quick save, records the call outside every save, and answers at once that it waits for approval. A retry of a pending call is the same hold. A held call in a batch is refused. Calls are recorded one at a time per workspace; workspaces do not wait for each other.

The save made before a call stays pinned while the call waits, so pruning keeps the state from before it; once the call is answered the save is kept like any other.

With the call the gateway keeps the headers that carried a placeholder (wherever the agent's client put its credential: `Authorization`, `x-api-key`, ...), never a value. An approved call is sent with those headers, the values swapped in as on any request, so it reaches the server the way the agent's own call would have.

| State | Meaning |
| --- | --- |
| `pending` | waiting; becomes `expired` after 24 hours |
| `sending` | approved; moved here before anything leaves |
| `done`, `failed` | the server's answer |
| `unknown` | no clear answer, or the engine died while sending: never retried |
| `denied`, `dropped`, `expired` | never sent |

API: `GET /v1/holds?workspace=`, `POST /v1/holds/{id}/approve` and `.../deny` take an admin key only, never the key the agent's workspace was made with. `DELETE /v1/workspaces/{id}/holds` withdraws a workspace's waiting calls and takes any key that may change the workspace. Approval checks the workspace may still call the tool. `sent_before`, on every hold returned, marks a call identical to one this workspace already sent.

Argument values of held calls are kept in the state database (a person has to read them), unlike the audit log, which keeps names only.

## Release notes

- New: tools can be held for approval (`hold` on an MCP server; `/v1/holds`, and the Go client's `Holds`, `ApproveHold`, `DenyHold`, `DropHolds`).
- New: a held call keeps what the server said when it ran (a link to what was made, or why it failed), up to 2000 bytes, in the hold's `result`.
- New: the secrets proxy passes WebSockets. The handshake is checked and gets secrets like any request. When it carried one, the server's frames are read: a secret value echoed in a message, even split across frames, reaches the workspace as asterisks, and compression is not offered (a compressed frame ends the stream).
- Fix: a secret value an upstream echoed in an answer's body reached the workspace; only headers were masked. Bodies are masked too now (the placeholder in its place); an answer the proxy cannot read for it (compressed when it asked for no compression) is refused with 502.
- New: programs that ignore `HTTPS_PROXY` now go through the proxy instead of failing: a workspace's connections to ports 443 and 80 are redirected to it and routed by the name they ask for (SNI or Host). Nothing becomes reachable that the allow-list did not already allow.
