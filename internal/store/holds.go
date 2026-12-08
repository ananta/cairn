package store

import (
	"context"
	"time"
)

// Hold is a tool call waiting for, or answered by, a person. Headers are the
// call's headers that carried a placeholder (JSON), never a secret's value.
type Hold struct {
	ID, WorkspaceID, Server, Tool, Arguments, State, SaveID, Result, Headers string
	CreatedAt, ExpiresAt, DecidedAt                                          time.Time
	// Request: a held web request as it will be sent (cookies and all).
	Request string
}

const holdCols = `id, workspace_id, server, tool, arguments, state, save_id, result, created_at, expires_at, decided_at, headers, request`

func (s *Store) AddHold(ctx context.Context, h Hold) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO holds (`+holdCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,0,?,?)`,
		h.ID, h.WorkspaceID, h.Server, h.Tool, h.Arguments, h.State, h.SaveID, h.Result, h.CreatedAt.UnixNano(), h.ExpiresAt.UnixNano(), h.Headers, h.Request)
	return err
}

// Holds, oldest first; an empty argument matches everything.
func (s *Store) Holds(ctx context.Context, id, workspace string) ([]Hold, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+holdCols+` FROM holds WHERE (?1 = '' OR id = ?1) AND (?2 = '' OR workspace_id = ?2) ORDER BY created_at, rowid`, id, workspace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Hold{}
	for rows.Next() {
		var h Hold
		var created, expires, decided int64
		if err := rows.Scan(&h.ID, &h.WorkspaceID, &h.Server, &h.Tool, &h.Arguments, &h.State, &h.SaveID, &h.Result, &created, &expires, &decided, &h.Headers, &h.Request); err != nil {
			return nil, err
		}
		h.CreatedAt, h.ExpiresAt = time.Unix(0, created), time.Unix(0, expires)
		if decided != 0 {
			h.DecidedAt = time.Unix(0, decided)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// MoveHold changes a hold's state only if it is still in from: of two
// answers to one hold, exactly one wins.
func (s *Store) MoveHold(ctx context.Context, id, from, to, result string, at time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE holds SET state = ?, result = ?, decided_at = ? WHERE id = ? AND state = ?`, to, result, at.UnixNano(), id, from)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
