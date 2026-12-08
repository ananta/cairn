# Held tool calls: a person approves before the call goes out

Status: built in the engine and API, with unit tests. No catalog scenarios, CLI, client or SDK support yet.

A server in a workspace's `mcp` list may name tools in `hold` (`["*"]`: all). A call to one is not forwarded: the gateway takes a quick save, records the call outside every save, and answers at once that it waits for approval. A retry of a pending call is the same hold. A held call in a batch is refused.

| State | Meaning |
| --- | --- |
| `pending` | waiting; becomes `expired` after 24 hours |
| `sending` | approved; moved here before anything leaves |
| `done`, `failed` | the server's answer |
| `unknown` | no clear answer, or the engine died while sending: never retried |
| `denied`, `dropped`, `expired` | never sent |

API (admin or operator token only): `GET /v1/holds?workspace=`, `POST /v1/holds/{id}/approve`, `.../deny`, `DELETE /v1/workspaces/{id}/holds`. Approval checks the workspace may still call the tool. `sent_before` marks a call identical to one already sent.

Argument values of held calls are kept in the state database (a person has to read them), unlike the audit log, which keeps names only.

## Release notes

- New: tools can be held for approval.
- New: the secrets proxy passes WebSockets. The handshake is checked and gets secrets like any request; the stream after it is passed through unread.
- New: programs that ignore `HTTPS_PROXY` now go through the proxy instead of failing: a workspace's connections to ports 443 and 80 are redirected to it and routed by the name they ask for (SNI or Host). Nothing becomes reachable that the allow-list did not already allow.
- Security fix: the MCP gateway read keys without regard to case and forwarded the original bytes, so a crafted message could call a tool off the list on a server that matches keys exactly. Requests are now refused or rewritten as checked, and only POST may carry a body.
