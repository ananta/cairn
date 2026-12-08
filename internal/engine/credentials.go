package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/AQLD/cairn/internal/creds"
	"github.com/AQLD/cairn/internal/runtime"
	"github.com/AQLD/cairn/internal/store"
)

// A user's credentials: the company's own credential for one of its users
// (their GitHub token, their Jira token), kept where the company keeps
// secrets. Cairn stores a reference to it (k8s://ns/secret/key), never the
// value: the proxy fetches the value when a request from one of that
// user's workspaces needs it, swaps it in for the placeholder the workspace
// holds, and only for the hosts it may go to. A workspace uses its own
// user's credentials only; with none of a name it falls back to a shared
// secret (an admin's, for the whole company), never to another user's.

// Credential is a user's credential as the API shows it: never a value.
type Credential struct {
	User      string    `json:"user"`
	Name      string    `json:"name"`
	Hosts     []string  `json:"hosts"`
	Ref       string    `json:"ref"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (e *Engine) needCredentials() error {
	if e.cfg.Credentials == nil {
		return fmt.Errorf("%w: this engine has no credential backend: it reads Kubernetes Secrets when it runs in Kubernetes, files from its credentials folder (cairnd --credentials-dir, default /etc/cairn/credentials), HashiCorp Vault when VAULT_ADDR is set, and AWS Secrets Manager with AWS keys in its environment", ErrUnsupported)
	}
	return nil
}

// SetCredential records where one of user's credentials is kept and the hosts
// it may be sent to.
func (e *Engine) SetCredential(ctx context.Context, user, name, ref string, hosts []string) (Credential, error) {
	if err := e.needCredentials(); err != nil {
		return Credential{}, err
	}
	if user == "" {
		return Credential{}, fmt.Errorf("%w: a credential belongs to a user", ErrInvalid)
	}
	if err := validUser(user); err != nil {
		return Credential{}, err
	}
	if !validSecretName(name) {
		return Credential{}, fmt.Errorf("%w: credential name %q: letters, digits and _ only, not starting with a digit", ErrInvalid, name)
	}
	if len(hosts) == 0 {
		return Credential{}, fmt.Errorf("%w: credential %s needs at least one host it may be sent to", ErrInvalid, name)
	}
	if eg, err := runtime.ParseEgress(hosts); err != nil {
		return Credential{}, fmt.Errorf("%w: credential %s: %v", ErrInvalid, name, err)
	} else if eg.Web {
		return Credential{}, fmt.Errorf("%w: credential %s: name the hosts it may be sent to, not %q", ErrInvalid, name, runtime.WebEntry)
	}
	r, err := creds.ParseRef(ref)
	if err != nil {
		return Credential{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := e.cfg.Credentials.Check(r); err != nil {
		return Credential{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	now := e.cfg.Now()
	created := now
	if old, err := e.store.GetCredential(ctx, user, name); err == nil {
		created = old.CreatedAt
	}
	c := store.Credential{User: user, Name: name, Hosts: hosts, Ref: r.String(), CreatedAt: created, UpdatedAt: now}
	if err := e.store.PutCredential(ctx, c); err != nil {
		return Credential{}, err
	}
	e.note(ctx, "", "credential_set", fmt.Sprintf("credential %s of %s set: %s, for %s", name, user, r, strings.Join(hosts, ", ")), nil,
		map[string]any{"user": user, "credential": name, "ref": r.String(), "hosts": hosts})
	return publicCredential(c), nil
}

// ListCredentials lists one user's credentials ("" for every user's).
func (e *Engine) ListCredentials(ctx context.Context, user string) ([]Credential, error) {
	list, err := e.store.ListCredentials(ctx, user)
	if err != nil {
		return nil, err
	}
	out := make([]Credential, 0, len(list))
	for _, c := range list {
		out = append(out, publicCredential(c))
	}
	return out, nil
}

// DeleteCredential forgets one of user's credentials (the value stays where
// the company keeps it).
func (e *Engine) DeleteCredential(ctx context.Context, user, name string) error {
	if err := e.store.DeleteCredential(ctx, user, name); err != nil {
		return err
	}
	e.note(ctx, "", "credential_delete", fmt.Sprintf("credential %s of %s deleted", name, user), nil, map[string]any{"user": user, "credential": name})
	return nil
}

func publicCredential(c store.Credential) Credential {
	return Credential{User: c.User, Name: c.Name, Hosts: c.Hosts, Ref: c.Ref, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt}
}

// credentialSource says where a workspace's value for a name came from, for
// the audit: "user credential k8s://…" or "shared secret".
type credentialSource struct {
	User string // the user whose credential it was ("" for a shared secret)
	Ref  string
}

// resolveSecret is what a workspace of user uses for name: user's own
// credential if there is one, else the shared secret of that name. It tells
// which, without the value.
func (e *Engine) resolveSecret(ctx context.Context, user, name string) (credentialSource, []string, error) {
	if user != "" {
		c, err := e.store.GetCredential(ctx, user, name)
		if err == nil {
			return credentialSource{User: user, Ref: c.Ref}, c.Hosts, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return credentialSource{}, nil, err
		}
	}
	if err := e.needSecrets(); err != nil {
		return credentialSource{}, nil, fmt.Errorf("%w: no credential %q", ErrInvalid, name)
	}
	s, err := e.store.GetSecret(ctx, name)
	if err != nil {
		return credentialSource{}, nil, err
	}
	return credentialSource{}, s.Hosts, nil
}

// credentialValue fetches the value for a resolved name, for the proxy only.
func (e *Engine) credentialValue(ctx context.Context, src credentialSource, name string) ([]byte, error) {
	if src.Ref == "" {
		v, _, err := e.secretValue(ctx, name)
		return v, err
	}
	if err := e.needCredentials(); err != nil {
		return nil, err
	}
	r, err := creds.ParseRef(src.Ref)
	if err != nil {
		return nil, err
	}
	return e.cfg.Credentials.Fetch(ctx, r)
}
