package acceptance

import (
	"strings"
	"time"

	"github.com/AQLD/cairn/client"
)

// G5.11.8 and G5.11.9: tools whose calls wait for a person
// (docs/design/mcp-holds.md). alice's agent may search tickets and delete a
// project; deleting waits for approval.

func heldWorkspace(e *Env) (w *secretWorld, ws *client.Workspace, token string, app *client.Client) {
	e.T.Helper()
	w, kube := userCredentials(e, time.Minute)
	w.startMCP(e)
	token = secretValue()
	kube.set("agents", "alice-tickets", "token", token)
	_, err := e.C.SetCredential(e.Ctx, "alice@corp.example", "MCP_TOKEN", "k8s://agents/alice-tickets/token", []string{w.allowedIP})
	e.Must(err)
	app, _ = keyClient(e, "company-app", "write")
	server := ticketsServer(w, "search_tickets", "delete_project")
	server.Hold = []string{"delete_project"}
	ws, err = app.CreateWorkspace(e.Ctx, client.CreateWorkspace{Name: "alice", User: "alice@corp.example", MCP: []client.MCPServer{server}})
	e.Must(err)
	return w, ws, token, app
}

// callHeld calls delete_project from inside the workspace and checks it was
// answered as waiting.
func callHeld(e *Env, w *secretWorld, ws, project string) {
	e.T.Helper()
	out, ok := rpc(e, ws, "https://"+w.allowedIP+":9443/mcp",
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_project","arguments":{"id":"`+project+`"}}}`, "application/json")
	if !ok || !strings.Contains(out, "waiting for the user's approval") {
		e.T.Fatalf("a held call: %s, want it answered as waiting", out)
	}
}

func holdsOf(e *Env, ws string) []client.Hold {
	e.T.Helper()
	hs, err := e.C.Holds(e.Ctx, ws)
	e.Must(err)
	return hs
}

func init() {
	register("G5.11.8", func(e *Env) {
		w, ws, token, app := heldWorkspace(e)
		callHeld(e, w, ws.ID, "7")
		callHeld(e, w, ws.ID, "7") // the agent retries
		if strings.Contains(mcpLog(e, w, w.allowedIP), "delete_project") {
			e.T.Fatal("a held call reached the server before anyone approved it")
		}
		hs := holdsOf(e, ws.ID)
		if len(hs) != 1 || hs[0].State != "pending" || hs[0].Tool != "delete_project" || !strings.Contains(string(hs[0].Arguments), `"7"`) {
			e.T.Fatalf("holds: %+v, want one pending delete_project", hs)
		}
		h := hs[0]
		sv, err := e.C.GetSave(e.Ctx, h.SaveID)
		e.Must(err)
		if !sv.Pinned {
			e.T.Fatal("the save made before the call is not pinned while it waits")
		}
		// an allowed tool is not held
		if !callTool(e, w, ws.ID, "search_tickets") {
			e.T.Fatal("an allowed tool that is not held was refused")
		}

		if _, err := app.ApproveHold(e.Ctx, h.ID); err == nil {
			e.T.Fatal("a key that is not an admin's approved a held call")
		}
		got, err := e.C.ApproveHold(e.Ctx, h.ID)
		e.Must(err)
		if got.State != "done" {
			e.T.Fatalf("approved: %+v, want done", got)
		}
		want := "delete_project " + sha("Bearer "+token)
		if log := mcpLog(e, w, w.allowedIP); strings.Count(log, "delete_project") != 1 || !strings.Contains(log, want) {
			e.T.Fatalf("the server's log: %q, want the call once with alice's token in the header the agent used", log)
		}
		if _, err := e.C.ApproveHold(e.Ctx, h.ID); err == nil {
			e.T.Fatal("a call was approved twice")
		}
		if n := strings.Count(mcpLog(e, w, w.allowedIP), "delete_project"); n != 1 {
			e.T.Fatalf("the call reached the server %d times", n)
		}
		sv, err = e.C.GetSave(e.Ctx, h.SaveID)
		e.Must(err)
		if sv.Pinned {
			e.T.Fatal("the save stays pinned after the call was answered")
		}
	})

	register("G5.11.9", func(e *Env) {
		w, ws, _, app := heldWorkspace(e)
		approveFails := func(h client.Hold) {
			e.T.Helper()
			if _, err := e.C.ApproveHold(e.Ctx, h.ID); err == nil {
				e.T.Fatalf("hold %s (%s) was approved", h.ID, h.State)
			}
		}

		callHeld(e, w, ws.ID, "1")
		denied, err := e.C.DenyHold(e.Ctx, holdsOf(e, ws.ID)[0].ID)
		e.Must(err)
		if denied.State != "denied" {
			e.T.Fatalf("denied: %+v", denied)
		}
		approveFails(*denied)

		callHeld(e, w, ws.ID, "2")
		n, err := app.DropHolds(e.Ctx, ws.ID) // its agent was stopped
		e.Must(err)
		if n != 1 {
			e.T.Fatalf("dropped %d, want 1", n)
		}

		callHeld(e, w, ws.ID, "3")
		e.Must(app.DeleteWorkspace(e.Ctx, ws.ID))
		hs := holdsOf(e, ws.ID)
		if len(hs) != 3 || hs[1].State != "dropped" || hs[2].State != "dropped" {
			e.T.Fatalf("holds after a drop and a delete: %+v", hs)
		}
		approveFails(hs[1])
		approveFails(hs[2])
		if strings.Contains(mcpLog(e, w, w.allowedIP), "delete_project") {
			e.T.Fatal("a denied or withdrawn call reached the server")
		}
	})
}
