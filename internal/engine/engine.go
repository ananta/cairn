// Package engine runs workspaces: their lifecycle, files, saves, resumes and
// copies, and recovery after a crash.
//
// Every state change is recorded in the store before the engine acts on it, and
// every multi-step operation is written so that a crash at any point leaves
// something recovery can finish or roll back. Open runs that recovery.
package engine

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AQLD/cairn/internal/creds"
	"github.com/AQLD/cairn/internal/disk"
	"github.com/AQLD/cairn/internal/eventlog"
	"github.com/AQLD/cairn/internal/failpoint"
	"github.com/AQLD/cairn/internal/objstore"
	"github.com/AQLD/cairn/internal/redact"
	"github.com/AQLD/cairn/internal/runtime"
	"github.com/AQLD/cairn/internal/save"
	"github.com/AQLD/cairn/internal/secrets"
	"github.com/AQLD/cairn/internal/store"
)

// Errors callers can match with errors.Is. The API maps each to a status code.
var (
	ErrNotFound    = store.ErrNotFound
	ErrInvalid     = errors.New("invalid argument")
	ErrConflict    = errors.New("conflict")
	ErrUnsupported = runtime.ErrUnsupported
	ErrCorrupt     = save.ErrCorrupt
	// ErrInsufficientStorage: the save would not fit (checked up front) or the
	// disk filled while writing it. Nothing is left half written.
	ErrInsufficientStorage = errors.New("insufficient storage")
	// ErrBusy: a limit on concurrent work was reached; retry shortly.
	ErrBusy = errors.New("too many requests")
)

// DefaultMinFreeBytes is the free space a save must leave on the disk.
const DefaultMinFreeBytes = 512 << 20

// MaxCopies is the most copies one request may make.
const MaxCopies = 64

// copyParallel is how many copies of one request are built at once.
const copyParallel = 4

// DefaultRetention is how long a deleted save can be recovered before it is purged.
const DefaultRetention = 7 * 24 * time.Hour

type Config struct {
	DataDir   string
	Runtime   runtime.Runtime
	Logger    *slog.Logger
	Retention time.Duration    // how long deleted saves are kept; DefaultRetention if zero
	Now       func() time.Time // clock; time.Now if nil (tests move it forward)
	// KeepSaves and KeepSavesFor are the pruning policy (see Prune): keep each
	// workspace's newest KeepSaves saves and those younger than KeepSavesFor.
	// Zero means the default (DefaultKeepSaves, DefaultKeepSavesFor); a
	// negative value turns that limit off.
	KeepSaves    int
	KeepSavesFor time.Duration
	Failpoints   *failpoint.Set // tests only
	// MinFreeBytes is the free space a save must leave behind; a save that would
	// go below it is refused before anything is written. DefaultMinFreeBytes if 0.
	MinFreeBytes int64
	// DiskReserve is the free space on the data volume below which workspace
	// disks turn read-only until there is room again (see pressure.go).
	// DefaultDiskReserve if 0; negative turns the guard off.
	DiskReserve int64
	// ExclusiveWait bounds how long a full save or resume waits for running
	// commands (default DefaultExclusiveWait).
	ExclusiveWait time.Duration
	// DefaultTemplate is used when a create request names none. Runtimes that
	// boot a real sandbox (runsc) need one: an empty filesystem has no shell.
	DefaultTemplate string
	// DiskMB is the disk size of a workspace created without one
	// (DefaultDiskMB if 0). Sizes are enforced with a disk image per workspace
	// where the machine supports them (Linux, root, mkfs.ext4, loop devices).
	DiskMB int64
	// SecretsKey (32 bytes, kept outside DataDir) seals secret values in the
	// state store; without it the engine refuses secrets.
	SecretsKey []byte
	// Credentials fetches users' credentials from where the company keeps
	// them (credentials.go); nil: users' credentials are refused.
	Credentials *creds.Sources
	// ProxyRoots, if set, replaces the host's roots when workspace proxies
	// verify upstream servers (tests).
	ProxyRoots *x509.CertPool
	// ProxyDNS, if set, is the DNS server (host:port) workspace proxies ask
	// for the names they dial, instead of the host's resolvers (tests).
	ProxyDNS string
	// NoDiskImages keeps new workspaces in plain folders, with no disk limit.
	NoDiskImages bool
	// SharedTemplates makes workspaces share one read-only copy of their
	// template (an overlay on its base's root) instead of each getting its
	// own copy, where the host supports it: checked at Open, including that
	// overlayfs reports a write that fails underneath it to the program's
	// fsync (Linux 7.0's does not). cairnd turns it on by default; the zero
	// Config leaves it off.
	SharedTemplates bool
	// Warm keeps this many workspaces per template created and started
	// ahead of demand (the key "" is the default template); a create with
	// no limits or network set claims one at once. Nil or empty: no pool.
	Warm map[string]int
	// MaxCommands is how many commands one workspace may run at once
	// (DefaultMaxCommands if 0); more are refused with ErrBusy.
	MaxCommands int
	// MaxOps is how many heavy operations run at once (DefaultMaxOps if 0);
	// more wait for a slot.
	MaxOps int
	// Objects, if set, keeps a copy of every save in object storage, so saves
	// outlive this server (see remote.go).
	Objects objstore.Store
	// LeaseTTL is how long a workspace's owner record holds without renewal
	// (DefaultLeaseTTL if 0; owner.go). Another engine adopts the workspace
	// only after it runs out.
	LeaseTTL time.Duration
	// QuotaInterval is how often workspaces' run time is counted
	// (DefaultQuotaInterval if 0; quota.go).
	QuotaInterval time.Duration
	// DefaultRunQuota is the run-time quota of workspaces created without
	// one (0: none).
	DefaultRunQuota time.Duration
	// PolicyFile, if set, is the policy document (JSON) this engine enforces,
	// read at start and whenever it changes; the API then cannot apply one
	// (docs/design/policy.md). The Helm chart mounts it from a ConfigMap.
	PolicyFile string
	// PolicyPoll is how often the policy file is checked (5 s if zero).
	PolicyPoll time.Duration
	// RestoreState rebuilds the state database from its last backup and the
	// data folder (see state.go) if it is missing or damaged; a healthy one is
	// left alone, so the setting is safe to leave on.
	RestoreState bool
	// EventsPerWorkspace bounds each workspace's activity log
	// (eventlog.DefaultPerWorkspace if 0); older events are dropped.
	EventsPerWorkspace int
	EventsWriteDelay   time.Duration // tests only: hold activity log writes back
	// AuditStream, if set, gets every recorded event as one JSON line once it
	// is committed: an append-only copy for a SIEM (cairnd --audit-log).
	AuditStream io.Writer
	// TerminalCloseGrace is how long a closed terminal's command may run on
	// before the engine stops it (default 10 s): closing must end the shell
	// even if the close is lost on its way into the sandbox.
	TerminalCloseGrace time.Duration
	// NoDeltaSaves writes every save's whole filesystem (format 1), as engines
	// before saves had bases did; tests use it to make saves of that format.
	NoDeltaSaves bool
}

type Engine struct {
	cfg       Config
	secrets   *secrets.Box // nil: no key, secrets refused
	proxyOnce sync.Once
	proxyTr   *http.Transport
	log       *slog.Logger
	store     *store.Store
	events    *eventlog.Log // activity log (activity.go)
	bases     baseState     // bases.go

	mu            sync.Mutex
	diskErr       error        // why new workspaces get no disk image; nil if they do
	pressured     atomic.Bool  // the disk pressure guard has frozen workspace filesystems
	noConditional atomic.Bool  // the object store ignores conditional writes: no leases (probeLeases)
	recheck       sync.Map     // save ID -> *sync.Mutex: one full recheck at a time (recheckSave)
	verified      atomic.Int64 // bytes of saves read to verify them (metrics; restores read a save once)
	startedAt     time.Time    // when this engine opened
	needsRepair   sync.Map     // workspace ID -> true: its disk hit write errors the guard saw
	deleting      sync.Map     // workspace ID -> true: being deleted, so the guard leaves its disk thawed
	saveTimeMu    sync.Mutex
	lastSave      time.Time  // the newest save time handed out (saveTime)
	movedTo       sync.Map   // workspace ID -> the engine that adopted it (owner.go)
	keyOver       sync.Map   // API key ID -> true: its workspaces used its run-time quota (quota.go)
	freezeMu      sync.Mutex // a guard freeze and a delete's thaw never interleave
	stopPressure  context.CancelFunc
	pressureDone  chan struct{}
	// overlayErr is why filesystems built on a base are copies rather than
	// overlays on its shared root; nil if they are overlays.
	overlayErr error
	// hostOverlay is whether this host can mount overlays safely at all,
	// whatever the flag: saves made while sharing restore on their shared
	// root even after sharing is switched off. Checked on first need.
	hostOverlayOnce sync.Once
	hostOverlayErr  error
	warm            warmState            // the warm pool (warm.go)
	warmMu          sync.Mutex           // guards warm.gen
	locks           map[string]*wsLock   // per workspace
	activity        map[string]time.Time // last use per workspace, for pausing idle ones
	previewMu       sync.Mutex
	previewK        []byte        // signs preview links (preview.go)
	ops             chan struct{} // slots for heavy operations
	running         sync.Map      // workspace/session -> struct{}: sessions running a cell

	uploadKick   chan struct{}      // wakes the uploader
	stopUploads  context.CancelFunc // ends it
	uploaderDone chan struct{}
	engineID     string // this engine, in workspaces' owner records (owner.go)
	stopQuota    context.CancelFunc
	stopPolicy   context.CancelFunc
	policyMu     sync.Mutex // one apply at a time (policy.go)
	specMu       sync.Mutex // one change to a workspace's recorded spec at a time
	liveMCP      sync.Map   // workspace ID → []MCPServer its proxy checks (SetMCP)
	holdLocks    sync.Map   // workspace ID → *sync.Mutex: one hold recorded at a time per workspace
	liveWeb      sync.Map   // workspace ID → *WebRules its proxy uses (SetWeb)
	quotaDone    chan struct{}
	stopOwners   context.CancelFunc
	ownerDone    chan struct{}
	refused      refusals // when each workspace was last recorded refused a host (refused.go)
}

// Spec is the part of a workspace the caller chooses.
type Spec struct {
	Limits   runtime.Limits `json:"limits"`
	Network  bool           `json:"network"`
	Template string         `json:"template,omitempty"`
	// Egress is the outbound allow-list (empty: no limit beyond Network).
	Egress []string `json:"egress,omitempty"`
	// Secrets the workspace uses, by name, and the placeholder it holds for
	// each (docs/design/secrets.md); never values.
	Secrets      []string          `json:"secrets,omitempty"`
	Placeholders map[string]string `json:"placeholders,omitempty"`
	// DiskImage: the files live in an image of Limits.DiskMB (see volume).
	// Decided at creation; workspaces made before disk limits have none.
	DiskImage bool `json:"disk_image,omitempty"`
	// Quota limits how long it may run (quota.go).
	Quota *Quota `json:"quota,omitempty"`
	// Docker: a Docker daemon can run inside (docs/compatibility.md).
	Docker bool `json:"docker,omitempty"`
	// User is the company's user the workspace belongs to (its own ID for
	// them: an email, an employee number); Labels are the app's own tags.
	User   string            `json:"user,omitempty"`
	Labels map[string]string `json:"labels,omitempty"`
	// MCP servers it may use, and their tools (mcpgateway.go).
	MCP []MCPServer `json:"mcp,omitempty"`
	// MCPGateway: made with MCP servers, so its network stays limited to its
	// allow-list and declared servers even if the list is emptied later.
	MCPGateway bool `json:"mcp_gateway,omitempty"`
	// Web: what its requests to sites may do (web.go); nil for none.
	Web *WebRules `json:"web,omitempty"`
}

// Workspace is what the engine reports about a workspace.
type Workspace struct {
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	State      store.WorkspaceState `json:"state"`
	Limits     runtime.Limits       `json:"limits"`
	Network    bool                 `json:"network"`
	Egress     []string             `json:"egress,omitempty"`
	Secrets    []string             `json:"secrets,omitempty"`
	Docker     bool                 `json:"docker,omitempty"`
	User       string               `json:"user,omitempty"`
	Labels     map[string]string    `json:"labels,omitempty"`
	MCP        []MCPServer          `json:"mcp,omitempty"`
	Web        *WebRules            `json:"web,omitempty"`
	Template   string               `json:"template,omitempty"`
	SourceSave string               `json:"source_save,omitempty"`
	BaseSave   string               `json:"base_save,omitempty"` // the save its state comes from: last saved, resumed or copied
	CreatedAt  time.Time            `json:"created_at"`
	UpdatedAt  time.Time            `json:"updated_at"`
	Owner      string               `json:"owner,omitempty"` // the API key that made it, if any
	Quota      *Quota               `json:"quota,omitempty"`
	RunSeconds float64              `json:"run_seconds"` // how long its sandbox has run
}

type Save struct {
	ID          string          `json:"id"`
	WorkspaceID string          `json:"workspace_id"`
	Kind        save.Kind       `json:"kind"`
	State       store.SaveState `json:"state"`
	Size        int64           `json:"size"`
	CreatedAt   time.Time       `json:"created_at"`
	DeletedAt   *time.Time      `json:"deleted_at,omitempty"`
	PurgeAfter  *time.Time      `json:"purge_after,omitempty"` // a deleted save can be undeleted until then
	Auto        bool            `json:"auto,omitempty"`        // made by the engine to pause the workspace
	Uploaded    bool            `json:"uploaded,omitempty"`    // a copy is in object storage
	// Parent is the save the workspace's state came from when this one was
	// made (the one it was last saved, resumed or copied from): a workspace's
	// saves form a tree, and rewinding then saving starts a branch.
	Parent string `json:"parent,omitempty"`
	// Pinned saves are kept by pruning, and delete refuses them until unpinned.
	Pinned bool `json:"pinned,omitempty"`
}

// Info describes the engine and what its runtime can do.
type Info struct {
	Runtime        string               `json:"runtime"`
	RuntimeVersion string               `json:"runtime_version"`
	Capabilities   runtime.Capabilities `json:"capabilities"`
	SaveFormat     int                  `json:"save_format"`
}

// Open starts the engine on a data folder and recovers from any crash.
func Open(ctx context.Context, cfg Config) (*Engine, error) {
	if cfg.DataDir == "" || cfg.Runtime == nil {
		return nil, errors.New("engine: DataDir and Runtime are required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.Retention <= 0 {
		cfg.Retention = DefaultRetention
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.LeaseTTL <= 0 {
		cfg.LeaseTTL = DefaultLeaseTTL
	}
	if cfg.QuotaInterval <= 0 {
		cfg.QuotaInterval = DefaultQuotaInterval
	}
	if cfg.DiskReserve == 0 {
		cfg.DiskReserve = DefaultDiskReserve
	}
	switch {
	case cfg.KeepSaves == 0:
		cfg.KeepSaves = DefaultKeepSaves
	case cfg.KeepSaves < 0:
		cfg.KeepSaves = pruneOff
	}
	switch {
	case cfg.KeepSavesFor == 0:
		cfg.KeepSavesFor = DefaultKeepSavesFor
	case cfg.KeepSavesFor < 0:
		cfg.KeepSavesFor = pruneOff
	}
	if cfg.ExclusiveWait <= 0 {
		cfg.ExclusiveWait = DefaultExclusiveWait
	}
	if cfg.MinFreeBytes <= 0 {
		cfg.MinFreeBytes = DefaultMinFreeBytes
	}
	if cfg.DiskMB == 0 {
		cfg.DiskMB = DefaultDiskMB
	}
	if cfg.MaxCommands <= 0 {
		cfg.MaxCommands = DefaultMaxCommands
	}
	if cfg.MaxOps <= 0 {
		cfg.MaxOps = DefaultMaxOps()
	}
	if cfg.DiskMB < disk.MinSizeMB {
		return nil, fmt.Errorf("engine: disk size must be at least %d MB", disk.MinSizeMB)
	}
	for _, d := range []string{cfg.DataDir, filepath.Join(cfg.DataDir, "workspaces"), filepath.Join(cfg.DataDir, "saves")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	e := &Engine{cfg: cfg, log: cfg.Logger}
	id, err := loadEngineID(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("engine id: %w", err)
	}
	e.engineID = id
	restore := false
	if cfg.RestoreState {
		var err error
		if restore, err = e.stateNeedsRestore(); err != nil {
			return nil, err
		}
	}
	if restore {
		if err := e.restoreStateFiles(); err != nil {
			return nil, fmt.Errorf("restore state: %w", err)
		}
	}
	st, err := store.Open(e.statePath())
	if errors.Is(err, store.ErrDamaged) {
		return nil, e.damagedState(err)
	}
	if err != nil {
		return nil, err
	}
	e = &Engine{startedAt: time.Now(), cfg: cfg, log: cfg.Logger, store: st, locks: map[string]*wsLock{}, activity: map[string]time.Time{}, ops: make(chan struct{}, cfg.MaxOps), engineID: id}
	// new saves are never older than the ones already made, across restarts
	if t, err := st.NewestSaveTime(ctx); err == nil {
		e.lastSave = t
	}
	if err := e.openEvents(); err != nil {
		st.Close()
		return nil, err
	}
	if err := e.openSecrets(); err != nil {
		st.Close()
		return nil, err
	}
	if cfg.NoDiskImages {
		e.diskErr = errors.New("disk images switched off")
	} else {
		e.diskErr = disk.Supported()
	}
	if e.diskErr != nil {
		e.log.Warn("workspace disk sizes are not enforced", "reason", e.diskErr.Error())
	}
	if !cfg.SharedTemplates {
		e.overlayErr = errors.New("shared templates not switched on (cairnd --shared-templates)")
	} else if err := os.MkdirAll(filepath.Join(cfg.DataDir, "workspaces"), 0o700); err != nil {
		e.overlayErr = err
	} else {
		e.overlayErr = e.hostOverlay()
	}
	if e.overlayErr != nil {
		e.log.Info("each workspace gets its own copy of its template", "reason", e.overlayErr.Error())
	}
	if restore {
		if err := e.reconcile(ctx); err != nil {
			st.Close()
			e.events.Close()
			return nil, fmt.Errorf("restore state: %w", err)
		}
		e.log.Info("state database rebuilt from its backup and the data folder")
	}
	if err := e.recover(ctx); err != nil {
		st.Close()
		e.events.Close()
		return nil, fmt.Errorf("recover: %w", err)
	}
	if _, err := e.Prune(ctx); err != nil {
		st.Close()
		e.events.Close()
		return nil, fmt.Errorf("prune: %w", err)
	}
	if _, err := e.PurgeExpired(ctx); err != nil {
		st.Close()
		e.events.Close()
		return nil, fmt.Errorf("purge: %w", err)
	}
	if e.diskErr == nil {
		e.thawAll(ctx) // left frozen by an engine that stopped under pressure
	}
	if e.diskErr == nil && cfg.DiskReserve > 0 {
		pctx, cancel := context.WithCancel(context.Background())
		e.stopPressure, e.pressureDone = cancel, make(chan struct{})
		go e.pressureGuard(pctx)
	}
	e.refreshKeyQuotas(ctx)
	qctx, qcancel := context.WithCancel(context.Background())
	e.stopQuota, e.quotaDone = qcancel, make(chan struct{})
	go e.quotaLoop(qctx)
	if cfg.PolicyFile != "" {
		// a policy that cannot be read would leave keys unlimited: refuse to start
		if err := e.applyPolicyFile(ctx); err != nil {
			e.stopQuota()
			<-e.quotaDone
			st.Close()
			e.events.Close()
			return nil, err
		}
		pctx, pcancel := context.WithCancel(context.Background())
		e.stopPolicy = pcancel
		every := cfg.PolicyPoll
		if every == 0 {
			every = 5 * time.Second
		}
		go e.watchPolicyFile(pctx, every)
	}
	if err := e.startWarm(ctx); err != nil {
		st.Close()
		e.events.Close()
		return nil, fmt.Errorf("warm pool: %w", err)
	}
	if e.remoteOn() {
		uctx, cancel := context.WithCancel(context.Background())
		// learn saves made elsewhere, but never wait long on the store: one
		// that is down or hanging is retried in the background instead
		ictx, icancel := context.WithTimeout(ctx, importWait)
		err := e.importRemote(ictx)
		icancel()
		if err != nil {
			e.log.Error("could not read saves from object storage yet; retrying in the background", "store", cfg.Objects.String(), "err", err)
		}
		e.uploadKick, e.stopUploads, e.uploaderDone = make(chan struct{}, 1), cancel, make(chan struct{})
		go e.uploader(uctx, err != nil)
		if e.leases() != nil {
			// the store's conditional writes are probed by the owner loop,
			// before it writes any owner record: opening never waits on it
			octx, ocancel := context.WithCancel(context.Background())
			e.stopOwners, e.ownerDone = ocancel, make(chan struct{})
			go e.ownerLoop(octx, false)
		} else if !e.noConditional.Load() {
			e.log.Warn("object storage cannot write conditionally: no owner records, so nothing stops two servers adopting one workspace", "store", cfg.Objects.String())
		}
	}
	return e, nil
}

// Close closes the state store. Workspaces' sandboxes keep running: they
// belong to the workspaces, not to this process, and the next Open picks them
// up again. Warm workspaces' sandboxes are stopped: they are no one's.
func (e *Engine) Close() error {
	e.stopWarm()
	// warm sandboxes are no one's: they stop with the engine (bounded, so a
	// stuck sandbox never holds up a shutdown)
	wctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	if err := e.stopWarmSandboxes(wctx); err != nil {
		e.log.Warn("could not stop every warm workspace's sandbox", "err", err)
	}
	cancel()
	if e.stopPressure != nil {
		e.stopPressure()
		<-e.pressureDone
		if e.pressured.Load() {
			// A freeze is held by a running engine. Sandboxes outlive this one,
			// and a process writing to a frozen filesystem waits in the kernel,
			// where nothing can kill it: leave none frozen. The next engine
			// freezes them again if the volume is still nearly full.
			e.log.Warn("engine stopping under disk pressure: workspace disks thawed")
			e.thawAll(context.Background())
		}
	}
	if e.stopOwners != nil {
		e.stopOwners()
		<-e.ownerDone
	}
	if e.stopPolicy != nil {
		e.stopPolicy()
	}
	if e.stopQuota != nil {
		e.stopQuota()
		<-e.quotaDone
	}
	if e.stopUploads != nil {
		e.stopUploads()
		<-e.uploaderDone
	}
	if err := e.events.Close(); err != nil {
		e.log.Error("close activity log", "err", err)
	}
	return e.store.Close()
}

// StopAll stops every workspace's sandbox, warm ones included, for a host
// being drained or a test cleaning up. Workspaces stay recorded as running;
// the next Open starts them.
func (e *Engine) StopAll(ctx context.Context) error {
	ws, err := e.store.ListWorkspaces(ctx)
	if err != nil {
		return err
	}
	first := e.stopWarmSandboxes(ctx)
	for i := range ws {
		spec, err := e.runtimeSpec(&ws[i])
		if err == nil {
			err = e.cfg.Runtime.Stop(ctx, spec)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

// verify checks every file of a save against its manifest (save.Verify),
// counting the bytes read. Background checks hash one file at a time.
func (e *Engine) verify(dir string) (*save.Manifest, error) { return e.verifyWith(dir, 1) }

// verifyNow is verify for a restore someone is waiting on: files are hashed
// on every CPU at once.
func (e *Engine) verifyNow(dir string) (*save.Manifest, error) {
	return e.verifyWith(dir, goruntime.GOMAXPROCS(0))
}

// verifyNowExcept is verifyNow leaving out the file fs, which the caller
// hashes while extracting it.
func (e *Engine) verifyNowExcept(dir string, fs *save.File) (*save.Manifest, error) {
	m, err := save.VerifyExcept(dir, goruntime.GOMAXPROCS(0), fs.Name)
	if err == nil {
		e.verified.Add(m.Size() - fs.Size)
	}
	return m, err
}

func (e *Engine) verifyWith(dir string, workers int) (*save.Manifest, error) {
	m, err := save.VerifyWith(dir, workers)
	if err == nil {
		e.verified.Add(m.Size())
	}
	return m, err
}

// VerifiedBytes is how many bytes of saves this engine has read to verify them.
func (e *Engine) VerifiedBytes() int64 { return e.verified.Load() }

// Counts reports workspaces and saves by state, for metrics.
func (e *Engine) Counts(ctx context.Context) (*store.Counts, error) { return e.store.Counts(ctx) }

func (e *Engine) Info() Info {
	caps := e.cfg.Runtime.Capabilities()
	caps.DiskLimits = e.diskErr == nil // enforced by the engine, whatever the runtime
	caps.SharedTemplates = e.overlayErr == nil
	return Info{
		Runtime:        e.cfg.Runtime.Name(),
		RuntimeVersion: e.cfg.Runtime.Version(),
		Capabilities:   caps,
		SaveFormat:     save.FormatVersion,
	}
}

// --- workspaces ---

type CreateRequest struct {
	Name     string         `json:"name"`
	Limits   runtime.Limits `json:"limits"`
	Network  bool           `json:"network"`
	Template string         `json:"template,omitempty"`
	// Egress limits outbound traffic to these names ("pypi.org",
	// "*.github.com") and IPv4 ranges; it switches the network on.
	Egress []string `json:"egress,omitempty"`
	// Secrets the workspace may use, by name (see SetSecret); it switches
	// the network on.
	Secrets []string `json:"secrets,omitempty"`
	// Quota limits how long it may run; reaching it pauses the workspace.
	Quota *Quota `json:"quota,omitempty"`
	// Docker gives the workspace what a Docker daemon needs inside it
	// (docs/compatibility.md); refused where the runtime cannot keep that
	// from the host.
	Docker bool `json:"docker,omitempty"`
	// User is the company's user the workspace is for (their own ID for
	// them). A key bound to a user makes workspaces for that user only.
	User string `json:"user,omitempty"`
	// Labels are the app's own tags, to find workspaces by (ListWorkspaces).
	Labels map[string]string `json:"labels,omitempty"`
	// MCP servers the workspace may use, and the tools it may call on each
	// (docs/design/mcp-gateway.md). Declaring any switches the network on and
	// limits it to the allow-list (Egress) plus these servers, reached
	// through the engine's proxy only.
	MCP []MCPServer `json:"mcp,omitempty"`
	// Web rules hold the workspace's submissions to sites for a person
	// (docs/design/web-holds.md); they switch the network on and put its web
	// traffic through the engine's proxy.
	Web *WebRules `json:"web,omitempty"`
	// RequestKey makes the request idempotent: a retry with the same key
	// returns the workspace the first request created instead of a new one.
	RequestKey string `json:"-"`
}

func (e *Engine) createWorkspace(ctx context.Context, req CreateRequest) (*Workspace, error) {
	if req.Limits.CPUs < 0 || req.Limits.MemoryMB < 0 || req.Limits.DiskMB < 0 {
		return nil, fmt.Errorf("%w: limits cannot be negative", ErrInvalid)
	}
	if err := req.Quota.validate(); err != nil {
		return nil, err
	}
	if err := e.checkKeyQuota(ctx); err != nil {
		return nil, err
	}
	if req.Limits.DiskMB != 0 && req.Limits.DiskMB < disk.MinSizeMB {
		return nil, fmt.Errorf("%w: disk_mb must be at least %d", ErrInvalid, disk.MinSizeMB)
	}
	if req.Limits.DiskMB != 0 && e.diskErr != nil {
		e.log.Warn("workspace disk size is not enforced", "reason", e.diskErr.Error())
	}
	// the user first: which credentials a workspace may use depends on it
	if err := e.decideUser(ctx, &req); err != nil {
		return nil, err
	}
	// what the caller's policies allow, before anything the runtime decides,
	// so a refusal is the same on every runtime (docs/design/policy.md)
	if err := e.checkPolicy(ctx, "create", "", req.User, asked{Network: req.Network, Egress: req.Egress,
		Secrets: req.Secrets, MCP: req.MCP, Docker: req.Docker}, &req); err != nil {
		return nil, err
	}
	if req.Quota == nil && e.cfg.DefaultRunQuota > 0 { // after the policy's, which wins
		req.Quota = &Quota{RunSeconds: int64(e.cfg.DefaultRunQuota.Seconds())}
	}
	if req.Limits.DiskMB != 0 && req.Limits.DiskMB < disk.MinSizeMB {
		return nil, fmt.Errorf("%w: disk_mb must be at least %d", ErrInvalid, disk.MinSizeMB)
	}
	if len(req.MCP) > 0 {
		if err := validateMCP(req.MCP); err != nil {
			return nil, err
		}
		if !e.cfg.Runtime.Capabilities().NetworkControl {
			return nil, fmt.Errorf("%w: runtime %s cannot limit a workspace to its MCP servers (no network control)", ErrUnsupported, e.cfg.Runtime.Name())
		}
		for _, s := range req.MCP {
			if s.Secret != "" && !slices.Contains(req.Secrets, s.Secret) {
				req.Secrets = append(req.Secrets, s.Secret)
			}
		}
		req.Network = true
	}
	if len(req.Secrets) > 0 {
		if !e.cfg.Runtime.Capabilities().NetworkControl {
			return nil, fmt.Errorf("%w: runtime %s cannot keep secrets out of workspaces (no network control)", ErrUnsupported, e.cfg.Runtime.Name())
		}
		for _, name := range req.Secrets {
			if _, _, err := e.resolveSecret(ctx, req.User, name); err != nil || !validSecretName(name) {
				return nil, fmt.Errorf("%w: no secret %q", ErrInvalid, name)
			}
		}
		req.Network = true
	}
	if req.Web != nil {
		if err := req.Web.validate(e.cfg.Now()); err != nil {
			return nil, err
		}
		if !e.cfg.Runtime.Capabilities().NetworkControl {
			return nil, fmt.Errorf("%w: runtime %s cannot put a workspace's web traffic through a proxy (no network control)", ErrUnsupported, e.cfg.Runtime.Name())
		}
		req.Network = true
	}
	if len(req.Egress) > 0 {
		if _, err := runtime.ParseEgress(req.Egress); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if !e.cfg.Runtime.Capabilities().NetworkControl {
			return nil, fmt.Errorf("%w: runtime %s cannot limit outbound traffic", ErrUnsupported, e.cfg.Runtime.Name())
		}
		req.Network = true
	}
	if req.Docker && !e.cfg.Runtime.Capabilities().Docker {
		return nil, fmt.Errorf("%w: runtime %s cannot run Docker inside a workspace without giving it the host", ErrUnsupported, e.cfg.Runtime.Name())
	}
	if !e.cfg.Runtime.Capabilities().NetworkControl {
		// The setting is recorded either way; Info reports that it is not enforced.
		e.log.Warn("runtime cannot control networking; workspace network setting is not enforced", "runtime", e.cfg.Runtime.Name())
	}
	if req.RequestKey != "" {
		if w, err := e.workspaceForKey(ctx, req.RequestKey, ""); err != nil || w != nil {
			return w, err
		}
	}
	template := req.Template
	if template == "" {
		template = e.cfg.DefaultTemplate
	}
	var templateSize int64
	if template != "" {
		t, err := e.GetTemplate(ctx, template)
		if err != nil {
			return nil, err
		}
		templateSize = t.Size
	}
	spec := Spec{Limits: req.Limits, Network: req.Network, Template: template, Egress: req.Egress, Secrets: req.Secrets, Quota: req.Quota, Docker: req.Docker, User: req.User, Labels: req.Labels, MCP: req.MCP, MCPGateway: len(req.MCP) > 0, Web: req.Web}
	if len(spec.Secrets) > 0 {
		spec.Placeholders = map[string]string{}
		for _, name := range spec.Secrets {
			spec.Placeholders[name] = newPlaceholder()
		}
	}
	e.diskFor(&spec)
	// a warm workspace made with exactly this spec, if the pool has one
	if w, err := e.claimWarm(ctx, spec, req.Name, req.RequestKey); errors.Is(err, store.ErrDuplicateKey) {
		return e.workspaceForKey(ctx, req.RequestKey, "") // lost a race with the same key
	} else if err != nil {
		return nil, err
	} else if w != nil {
		return toWorkspace(w)
	}
	if err := e.needSpace("the workspace", templateSize); err != nil {
		return nil, err
	}
	release, err := e.heavy(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	id := newID("ws")
	name := req.Name
	if name == "" {
		name = id
	}
	w, err := e.insertWorkspace(ctx, id, name, spec, "", req.RequestKey)
	if errors.Is(err, store.ErrDuplicateKey) {
		return e.workspaceForKey(ctx, req.RequestKey, "") // lost a race with the same key
	}
	if err != nil {
		return nil, err
	}
	if err := e.createRootfs(id, spec); failpoint.Crashed(err) {
		return nil, err // as a crash would: recovery finishes the job
	} else if err != nil {
		_ = e.store.SetWorkspaceState(ctx, id, store.Deleted)
		_ = e.store.ReleaseWorkspaceRequestKey(ctx, id)
		_ = e.removeWorkspaceDir(id, spec)
		return nil, noSpace(err)
	}
	if err := e.cfg.Failpoints.Check(failpoint.CreateBeforeReady); err != nil {
		return nil, err
	}
	if err := e.start(ctx, w); err != nil {
		return nil, err
	}
	return e.GetWorkspace(ctx, id)
}

// workspaceForKey returns the workspace a request key already created, nil if
// the key is unused, or an error if the key belongs to a different request or
// that request is still running. sourceSave must match for copies.
func (e *Engine) workspaceForKey(ctx context.Context, key, sourceSave string) (*Workspace, error) {
	w, err := e.store.WorkspaceByRequestKey(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	switch {
	case w.SourceSave != sourceSave:
		return nil, fmt.Errorf("%w: idempotency key was already used for a different request", ErrConflict)
	case w.State == store.Creating:
		return nil, fmt.Errorf("%w: a request with this idempotency key is still in progress", ErrConflict)
	case w.State == store.Deleted:
		return nil, fmt.Errorf("%w: the workspace this idempotency key created has been deleted", ErrConflict)
	}
	return toWorkspace(w)
}

func (e *Engine) insertWorkspace(ctx context.Context, id, name string, spec Spec, sourceSave, requestKey string) (*store.Workspace, error) {
	raw, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	w := store.Workspace{ID: id, Name: name, State: store.Creating, Spec: raw, SourceSave: sourceSave, BaseSave: sourceSave, RequestKey: requestKey, Owner: owner(ctx), CreatedAt: now, UpdatedAt: now}
	if err := e.store.CreateWorkspace(ctx, w); err != nil {
		return nil, err
	}
	if err := e.writeRecord(&w); err != nil {
		return nil, noSpace(err)
	}
	return &w, nil
}

func (e *Engine) start(ctx context.Context, w *store.Workspace) error {
	spec, err := e.runtimeSpec(w)
	if err != nil {
		return err
	}
	if err := e.cfg.Runtime.Start(ctx, spec); err != nil {
		return err
	}
	return e.store.SetWorkspaceState(ctx, w.ID, store.Running)
}

func (e *Engine) GetWorkspace(ctx context.Context, id string) (*Workspace, error) {
	w, err := e.store.GetWorkspace(ctx, id)
	if err != nil {
		return nil, err
	}
	if w.State.Hidden() {
		return nil, ErrNotFound
	}
	return toWorkspace(w)
}

func (e *Engine) ListWorkspaces(ctx context.Context) ([]Workspace, error) {
	ws, err := e.store.ListWorkspaces(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Workspace, 0, len(ws))
	for i := range ws {
		w, err := toWorkspace(&ws[i])
		if err != nil {
			return nil, err
		}
		out = append(out, *w)
	}
	return out, nil
}

// adopt re-creates a workspace this engine never knew from its save, under
// its own ID and name: a copy that keeps the original's identity. Recorded
// first (creating, from the save), so recovery finishes or undoes it like a
// copy. The caller holds the workspace's lock and a heavy slot.
func (e *Engine) adopt(ctx context.Context, saveID, id string, m *save.Manifest, later unchecked) (*Workspace, error) {
	if m.Workspace == nil {
		return nil, fmt.Errorf("%w: save %s does not describe its workspace (an older engine made it); copy it instead", ErrConflict, saveID)
	}
	var spec Spec
	if err := json.Unmarshal(m.Workspace.Spec, &spec); err != nil {
		return nil, fmt.Errorf("%w: save %s describes its workspace unreadably: %v", ErrCorrupt, saveID, err)
	}
	// the caller gets this workspace's settings as if it made it
	if err := e.checkPolicy(ctx, "adopt", id, spec.User, askedOf(spec), nil); err != nil {
		return nil, err
	}
	e.diskFor(&spec) // its size, in this engine's kind of disk
	// ours before anything is built: refused while another engine's lease
	// holds, and when another engine adopting it wins the race
	if err := e.takeOwner(ctx, id); err != nil {
		return nil, err
	}
	w, err := e.insertWorkspace(ctx, id, m.Workspace.Name, spec, saveID, "")
	if err != nil {
		return nil, err
	}
	rs, err := e.runtimeSpec(w)
	if err == nil {
		err = os.MkdirAll(e.workspaceDir(id), 0o700)
	}
	if err == nil {
		err = e.restoreInto(ctx, rs, spec, saveID, m, later, failpoint.CopyBeforeRunning)
	}
	if err == nil {
		err = e.store.SetWorkspaceState(ctx, id, store.Running)
	}
	if err != nil {
		if !failpoint.Crashed(err) {
			e.discardCreated(context.WithoutCancel(ctx), w, true)
		}
		return nil, err
	}
	e.log.Info("workspace adopted from its save", "workspace", id, "save", saveID)
	return e.GetWorkspace(ctx, id)
}

// deleteWorkspace stops a workspace and removes its filesystem. Its saves are
// kept, so it can still be copied from.
func (e *Engine) deleteWorkspace(ctx context.Context, id string) error {
	l := e.lock(id)
	l.lockNow() // deleting ends whatever runs; it does not wait for it
	defer l.Unlock()
	w, err := e.liveWorkspace(ctx, id)
	if err != nil {
		return err
	}
	defer e.dropAutoSave(ctx, w.PausedSave)
	defer e.forget(id)
	spec, err := e.runtimeSpec(w)
	if err != nil {
		return err
	}
	// a process blocked on a frozen disk cannot be stopped: thaw it first,
	// and keep the guard (which freezes again every check while the volume
	// is full) off it until it is gone
	e.freezeMu.Lock()
	e.deleting.Store(id, true)
	e.thawWorkspace(w)
	e.freezeMu.Unlock()
	defer e.deleting.Delete(id)
	_ = e.cfg.Failpoints.Check(failpoint.DeleteAfterThaw) // a delay only
	if err := e.cfg.Runtime.Stop(ctx, spec); err != nil {
		return err
	}
	if err := e.store.SetWorkspaceState(ctx, id, store.Deleted); err != nil {
		return err
	}
	ws, err := specOf(w)
	if err != nil {
		return err
	}
	if err := e.removeWorkspaceDir(id, ws); err != nil {
		return err
	}
	e.releaseOwner(id)
	return nil
}

// --- commands and files ---

type ExecRequest = runtime.ExecRequest
type ExecResult = runtime.ExecResult

// Exec runs a command and records it in the workspace's activity log.
func (e *Engine) Exec(ctx context.Context, id string, req ExecRequest) (ExecResult, error) {
	var stdout, stderr tail
	orig := req
	req.Stdout, req.Stderr = teeTo(req.Stdout, &stdout), teeTo(req.Stderr, &stderr)
	start := time.Now()
	res, err := e.exec(ctx, id, req)
	took := time.Since(start)
	data := map[string]any{"command": boundedArgs(redact.Args(orig.Argv)), "duration_ms": took.Milliseconds(),
		"stdout_bytes": stdout.n, "stderr_bytes": stderr.n}
	if orig.Dir != "" {
		data["dir"] = orig.Dir
	}
	if p := orig.Purpose; p != "" && len(p) <= 32 && strings.Trim(p, "abcdefghijklmnopqrstuvwxyz_") == "" {
		data["purpose"] = p
	}
	if len(orig.Env) > 0 {
		keys := make([]string, 0, len(orig.Env))
		for k := range orig.Env {
			keys = append(keys, k) // names only: values are often secrets
		}
		sort.Strings(keys)
		data["env"] = keys
	}
	summary := "exec: " + oneLine(commandLine(redact.Args(orig.Argv)))
	if err == nil {
		data["exit_code"], data["timed_out"] = res.ExitCode, res.TimedOut
		data["stdout_tail"], data["stderr_tail"] = stdout.String(), stderr.String()
		summary += " → " + ended(res.ExitCode, res.TimedOut) + " in " + seconds(took)
	}
	e.note(ctx, id, "exec", summary, err, data)
	// the sandbox's own memory limit stopped a process: say so on its own,
	// so clients that watch for limits need not read every command's output
	if m := oomNote.FindString(stderr.String()); m != "" {
		e.note(ctx, id, "limit", "memory limit: "+strings.TrimPrefix(m, "cairn: "), nil,
			map[string]any{"limit": "memory", "command": boundedArgs(redact.Args(orig.Argv))})
	}
	return res, err
}

// oomNote is what cairn-init writes after a command when the workspace's
// memory limit killed a process (cmd/cairn-init: watchMemory).
var oomNote = regexp.MustCompile(`cairn: out of memory: killed process [^\n]*`)

// teeTo also writes a command's output to t (w may be nil: output discarded).
func teeTo(w io.Writer, t *tail) io.Writer {
	if w == nil {
		return t
	}
	return io.MultiWriter(w, t)
}

func (e *Engine) exec(ctx context.Context, id string, req ExecRequest) (ExecResult, error) {
	if len(req.Argv) == 0 {
		return ExecResult{}, fmt.Errorf("%w: command is empty", ErrInvalid)
	}
	// relative to the workspace's root, or absolute inside it; never above it
	if c := path.Clean(filepath.ToSlash(req.Dir)); req.Dir != "" && (c == ".." || strings.HasPrefix(c, "../")) {
		return ExecResult{}, fmt.Errorf("%w: working directory %q is outside the workspace", ErrInvalid, req.Dir)
	}
	if err := e.checkDisk(ctx, id); err != nil {
		return ExecResult{}, err
	}
	l, w, err := e.useRunning(ctx, id)
	if err != nil {
		return ExecResult{}, err
	}
	defer l.RUnlock()
	defer e.touch(id)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done, err := l.command(cancel, e.cfg.MaxCommands)
	if err != nil {
		return ExecResult{}, err
	}
	defer done()
	spec, err := e.runtimeSpec(w)
	if err != nil {
		return ExecResult{}, err
	}
	return e.cfg.Runtime.Exec(ctx, spec, req)
}

// writeFile writes a file inside the workspace, creating parent folders.
func (e *Engine) writeFile(ctx context.Context, id, name string, r io.Reader, mode os.FileMode) error {
	rel, err := workspacePath(name)
	if err != nil {
		return err
	}
	if err := e.checkDisk(ctx, id); err != nil {
		return err
	}
	// a paused workspace's processes may hold this file: wake them first
	l, w, err := e.useRunning(ctx, id)
	if err != nil {
		return err
	}
	defer l.RUnlock()
	spec, err := specOf(w)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(e.rootDir(id))
	if err != nil {
		return err
	}
	defer root.Close()
	if dir := path.Dir(rel); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			if perr := e.pressureErr(err); perr != nil {
				return perr
			}
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
	}
	if e.pressured.Load() && spec.DiskImage {
		return errPressure // the disk is frozen: the write would wait for room
	}
	if mode == 0 {
		mode = 0o644
	}
	f, err := root.OpenFile(rel, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode.Perm())
	if err != nil {
		if perr := e.pressureErr(err); perr != nil {
			return perr
		}
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var dst io.Writer = f
	if !spec.DiskImage {
		// A plain folder shares the engine's volume: stop before the upload eats
		// the headroom saves and the state database need. (A disk image is
		// bounded by its own size.)
		dst = &spaceGuard{w: f, check: func() error { return e.needSpace("writing "+rel, 0) }}
	}
	_, err = io.Copy(dst, r)
	if errors.Is(err, ErrInsufficientStorage) {
		f.Close()
		_ = root.Remove(rel) // give the space back
		return err
	}
	if err == nil {
		err = fsync(f) // acknowledged means on disk: it survives a power cut
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDirsIn(root, path.Dir(rel)) // and so do the entries naming it
	}
	if perr := e.pressureErr(err); perr != nil {
		return perr
	}
	return diskFull(err, spec)
}

// pressureErr says why a write failed when the disk pressure guard made the
// workspace's disk read-only; nil for any other error.
func (e *Engine) pressureErr(err error) error {
	if err == nil || !errors.Is(err, syscall.EROFS) || !e.pressured.Load() {
		return nil
	}
	return errPressure
}

// errPressure: the disk pressure guard holds workspace writes.
var errPressure = fmt.Errorf("%w: the server's volume is nearly full, so workspace writes wait until there is room (reads still work)", ErrInsufficientStorage)

// spaceGuard checks free space every 64 MiB written.
type spaceGuard struct {
	w     io.Writer
	check func() error
	since int64
}

func (g *spaceGuard) Write(p []byte) (int, error) {
	if g.since >= 64<<20 {
		if err := g.check(); err != nil {
			return 0, err
		}
		g.since = 0
	}
	n, err := g.w.Write(p)
	g.since += int64(n)
	return n, err
}

// syncDirsIn syncs dir and every folder above it inside root, so a file just
// created there (and any folder created for it) is durably named.
func syncDirsIn(root *os.Root, dir string) error {
	for {
		d, err := root.Open(dir)
		if err != nil {
			return err
		}
		err = fsync(d)
		d.Close()
		if err != nil || dir == "." {
			return err
		}
		dir = path.Dir(dir)
	}
}

// openFile opens a file inside the workspace for reading. The caller closes it.
func (e *Engine) openFile(ctx context.Context, id, name string) (*os.File, os.FileInfo, error) {
	rel, err := workspacePath(name)
	if err != nil {
		return nil, nil, err
	}
	// Reading needs no running sandbox: a paused or stopped workspace's files
	// are on disk as saved, so a person can look at a waiting agent's work.
	w, err := e.liveWorkspace(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if w.State != store.Running && w.State != store.Paused && w.State != store.Stopped {
		return nil, nil, fmt.Errorf("%w: workspace %s is %s", ErrConflict, id, w.State)
	}
	root, err := os.OpenRoot(e.rootDir(id))
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	f, err := root.Open(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("%w: %s", ErrNotFound, name)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if info.IsDir() {
		f.Close()
		return nil, nil, fmt.Errorf("%w: %s is a folder", ErrInvalid, name)
	}
	return f, info, nil
}

// workspacePath turns a caller's path into a clean path relative to the
// workspace root. os.Root does the real enforcement, including symlinks.
func workspacePath(name string) (string, error) {
	p := path.Clean("/" + strings.ReplaceAll(name, `\`, "/"))
	rel := strings.TrimPrefix(p, "/")
	if rel == "" {
		return "", fmt.Errorf("%w: path is empty", ErrInvalid)
	}
	return rel, nil
}

// --- saves ---

// Save writes a quick (filesystem) or full (filesystem, memory and processes)
// save. A full save stops the workspace; resume it to continue (or use
// SaveWith and KeepRunning).
// requestKey, if set, makes the save idempotent: a retry returns the save the
// first request made, even if the engine crashed before replying.
func (e *Engine) Save(ctx context.Context, id string, kind save.Kind, requestKey string) (*Save, error) {
	return e.SaveWith(ctx, id, SaveOptions{Kind: kind, RequestKey: requestKey})
}

// SaveOptions are a save's settings.
type SaveOptions struct {
	Kind       save.Kind
	RequestKey string
	// KeepRunning brings a full save's workspace straight back from the save
	// it just wrote, memory and processes included, so the caller can carry
	// on (an agent saving before a risky step). Quick saves always keep
	// running.
	KeepRunning bool
}

// saveWith is SaveWith without the activity log (activity_ops.go).
//
// With KeepRunning, the sandbox is frozen instead of stopped: its memory is
// written while every process is held where it is, the filesystem is archived
// while nothing can touch it (so both halves describe the same moment), and
// the processes carry on once the save is committed. Nothing is restored, so
// keeping running costs no more than the save. The workspace stays recorded
// as saving until it is thawed: if the engine dies in between, recovery
// treats it like any interrupted save (the save is published if it was
// committed) and the runtime thaws the frozen sandbox when it adopts it, so
// the processes are never lost.
func (e *Engine) saveWith(ctx context.Context, id string, opts SaveOptions) (*Save, error) {
	kind, requestKey := opts.Kind, opts.RequestKey
	if kind == "" {
		kind = save.Quick
	}
	if requestKey != "" {
		if sv, err := e.saveForKey(ctx, requestKey, id); err != nil || sv != nil {
			return sv, err
		}
	}
	if kind != save.Quick && kind != save.Full {
		return nil, fmt.Errorf("%w: unknown save kind %q", ErrInvalid, kind)
	}
	if kind == save.Full && !e.cfg.Runtime.Capabilities().FullSave {
		return nil, fmt.Errorf("full save: %w (runtime %s)", ErrUnsupported, e.cfg.Runtime.Name())
	}
	keepRunning := kind == save.Full && opts.KeepRunning // quick saves always keep running
	freezer, canFreeze := e.cfg.Runtime.(runtime.Freezer)
	if keepRunning && !canFreeze {
		return nil, fmt.Errorf("full save that keeps running: %w (runtime %s)", ErrUnsupported, e.cfg.Runtime.Name())
	}
	release, err := e.heavy(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := e.wake(ctx, id); err != nil {
		return nil, err
	}
	e.touch(id)
	l := e.lock(id)
	if kind == save.Full {
		// nothing may run while memory is captured
		if err := l.lockAlone(ctx, e.cfg.ExclusiveWait, "a full save"); err != nil {
			return nil, err
		}
		defer l.Unlock()
	} else {
		l.RLock() // quick saves let commands keep running
		defer l.RUnlock()
	}
	w, err := e.runningWorkspace(ctx, id)
	if err != nil {
		return nil, err
	}
	spec, err := e.runtimeSpec(w)
	if err != nil {
		return nil, err
	}

	if err := e.checkSpace(spec); err != nil {
		return nil, err
	}

	saveID := newID("sv")
	now := e.saveTime()
	if err := e.store.CreateSave(ctx, store.Save{ID: saveID, WorkspaceID: id, Kind: string(kind), State: store.SavePending, CreatedAt: now, RequestKey: requestKey, Parent: w.BaseSave}); err != nil {
		if errors.Is(err, store.ErrDuplicateKey) {
			return e.saveForKey(ctx, requestKey, id) // lost a race with the same key
		}
		return nil, err
	}
	if kind == save.Full {
		if err := e.setSavingState(ctx, w, store.Saving); err != nil {
			return nil, err
		}
	}

	var m *save.Manifest
	if keepRunning {
		m, err = e.writeSaveFrozen(ctx, freezer, spec, saveID, now)
	} else {
		m, err = e.writeSave(ctx, spec, saveID, kind, now)
	}
	if failpoint.Crashed(err) {
		return nil, err
	}
	if err != nil {
		_ = e.store.DeleteSave(ctx, saveID)
		_ = e.setSavingState(ctx, w, store.Running)
		return nil, err
	}
	if err := e.cfg.Failpoints.Check(failpoint.SaveAfterCommit); err != nil {
		return nil, err
	}
	defer e.kickUploads()
	if err := e.store.MarkSaveReady(ctx, saveID, m.Size()); err != nil {
		return nil, err
	}
	if err := e.store.SetBaseSave(ctx, id, saveID); err != nil {
		return nil, err
	}
	switch {
	case keepRunning:
		if err := e.cfg.Failpoints.Check(failpoint.SaveBeforeThaw); err != nil {
			return nil, err
		}
		if err := freezer.Thaw(ctx, spec); err != nil {
			// the save is good; the processes are not coming back from here
			_ = e.cfg.Runtime.Stop(ctx, spec)
			_ = e.setSavingState(ctx, w, store.Stopped)
			return nil, fmt.Errorf("saved %s, but the workspace could not carry on (resume that save to continue): %w", saveID, err)
		}
		if err := e.cfg.Failpoints.Check(failpoint.SaveAfterThaw); err != nil {
			return nil, err
		}
		if err := e.setSavingState(ctx, w, store.Running); err != nil {
			return nil, err
		}
	case kind == save.Full:
		if err := e.setSavingState(ctx, w, store.Stopped); err != nil {
			return nil, err
		}
	}
	return e.GetSave(ctx, saveID)
}

// checkSpace refuses a save that would leave less than MinFreeBytes free. The
// filesystem size is a lower bound; a full save also needs room for memory.
func (e *Engine) checkSpace(spec runtime.Spec) error {
	size, err := dirSize(spec.RootDir)
	if err != nil {
		return err
	}
	free, err := freeBytes(e.savesDir())
	if err != nil {
		return err
	}
	need := uint64(size) + uint64(spec.Limits.MemoryMB)<<20 + uint64(e.cfg.MinFreeBytes)
	if free < need {
		return fmt.Errorf("%w: save needs about %d MB plus %d MB headroom, %d MB free",
			ErrInsufficientStorage, size>>20, e.cfg.MinFreeBytes>>20, free>>20)
	}
	return nil
}

// needSpace refuses work that would write about size bytes to the engine's
// volume and leave less than MinFreeBytes free. Workspace disks are sparse,
// so their sizes do not reserve space: this check is what keeps a full volume
// from turning into I/O errors inside workspaces.
func (e *Engine) needSpace(what string, size int64) error {
	free, err := freeBytes(e.cfg.DataDir)
	if err != nil {
		return err
	}
	if need := uint64(size) + uint64(e.cfg.MinFreeBytes); free < need {
		return fmt.Errorf("%w: %s needs about %d MB plus %d MB headroom, %d MB free",
			ErrInsufficientStorage, what, size>>20, e.cfg.MinFreeBytes>>20, free>>20)
	}
	return nil
}

// noSpace reports a host volume running out during a write as insufficient
// storage (a workspace's own full disk is diskFull's business).
func noSpace(err error) error {
	if err != nil && errors.Is(err, syscall.ENOSPC) && !errors.Is(err, ErrInsufficientStorage) {
		return fmt.Errorf("%w: %v", ErrInsufficientStorage, err)
	}
	return err
}

func (e *Engine) writeSave(ctx context.Context, spec runtime.Spec, saveID string, kind save.Kind, now time.Time) (*save.Manifest, error) {
	var memory func(dir string) error
	if kind == save.Full {
		memory = func(dir string) error { return e.cfg.Runtime.Checkpoint(ctx, spec, dir) }
	}
	return e.buildSave(ctx, spec, saveID, kind, now, memory)
}

// writeSaveFrozen writes a full save of a workspace that is frozen, not
// stopped, for the length of the save; the caller thaws it. If the save
// fails, the workspace is thawed here, its processes untouched.
func (e *Engine) writeSaveFrozen(ctx context.Context, f runtime.Freezer, spec runtime.Spec, saveID string, now time.Time) (*save.Manifest, error) {
	frozen := false
	m, err := e.buildSave(ctx, spec, saveID, save.Full, now, func(dir string) error {
		err := f.CheckpointFrozen(ctx, spec, dir)
		frozen = err == nil
		return err
	})
	if err != nil && frozen && !failpoint.Crashed(err) {
		if terr := f.Thaw(ctx, spec); terr != nil {
			e.log.Error("could not thaw a workspace after its save failed", "workspace", spec.ID, "err", terr)
		}
	}
	return m, err
}

// buildSave writes a save; memory, if set, writes a full save's memory first.
func (e *Engine) buildSave(ctx context.Context, spec runtime.Spec, saveID string, kind save.Kind, now time.Time, memory func(dir string) error) (*save.Manifest, error) {
	var info *save.WorkspaceInfo
	if w, err := e.store.GetWorkspace(ctx, spec.ID); err == nil {
		info = &save.WorkspaceInfo{Name: w.Name, Spec: w.Spec}
	}
	b, err := save.NewBuilder(e.savesDir(), save.Manifest{
		SaveID:         saveID,
		WorkspaceID:    spec.ID,
		Kind:           kind,
		CreatedAt:      now,
		Runtime:        e.cfg.Runtime.Name(),
		RuntimeVersion: e.cfg.Runtime.Version(),
		Workspace:      info,
	})
	if err != nil {
		return nil, err
	}
	crashed := false
	defer func() {
		if !crashed {
			b.Abort() // no-op after Commit
		}
	}()

	// A full save checkpoints first: that stops (or freezes) the sandbox, so the
	// filesystem is quiet when it is archived and the two halves describe the
	// same moment.
	if memory != nil {
		memDir, err := b.MemoryDir()
		if err != nil {
			return nil, err
		}
		if err := memory(memDir); err != nil {
			return nil, fmt.Errorf("save memory: %w", err)
		}
		if err := b.AddMemory(); err != nil {
			return nil, err
		}
		if e.rootLayered(spec.ID) {
			b.SetLayered() // restored onto the same kind of filesystem (see extractSave)
		}
	}

	// the filesystem: a delta against the base it was extracted from, else whole
	name, write := save.RootfsFile, func(w io.Writer) error { return save.TarDir(spec.RootDir, w) }
	if base, idx, since := e.saveBase(spec.ID); idx != nil {
		if err := b.SetBase(base); err != nil {
			return nil, err
		}
		asRoot := os.Geteuid() == 0 // ownership is restored (and so compared) only as root
		name, write = save.DeltaFile, func(w io.Writer) error {
			start := time.Now()
			st, err := save.WriteDelta(spec.RootDir, idx, since, asRoot, w)
			e.log.Info("filesystem delta", "save", saveID, "base", base.SHA256[:12], "changed", st.Changed,
				"removed", st.Removed, "hashed", st.Hashed, "bytes", st.Bytes, "took_ms", time.Since(start).Milliseconds())
			return err
		}
	}
	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(write(pw)) }()
	var src io.Reader = pr
	if err := e.cfg.Failpoints.Check(failpoint.SaveWrite); err != nil {
		src = &failingReader{r: pr, err: err}
	}
	if err := b.WriteFile(name, src); err != nil {
		pr.CloseWithError(err)
		if errors.Is(err, syscall.ENOSPC) {
			err = fmt.Errorf("%w: %v", ErrInsufficientStorage, err)
		}
		return nil, fmt.Errorf("save filesystem: %w", err)
	}
	if err := e.cfg.Failpoints.Check(failpoint.SaveBeforeCommit); err != nil {
		crashed = failpoint.Crashed(err)
		return nil, err
	}
	return b.Commit()
}

// saveBase returns the base a workspace's save can be a delta against, the
// base's index, and the time before which its files are untouched; a nil
// index means the save holds the whole filesystem.
func (e *Engine) saveBase(id string) (save.BaseRef, *save.Index, time.Time) {
	if e.cfg.NoDeltaSaves {
		return save.BaseRef{}, nil, time.Time{}
	}
	r, err := e.readBaseRecord(id)
	if err != nil {
		return save.BaseRef{}, nil, time.Time{}
	}
	// present at its size is enough to refer to it; every restore verifies it
	if info, err := os.Stat(e.basePath(r.Base.SHA256)); err != nil || info.Size() != r.Base.Size {
		e.log.Error("workspace base missing; saving its whole filesystem", "workspace", id, "base", r.Base.SHA256, "err", err)
		return save.BaseRef{}, nil, time.Time{}
	}
	idx, err := e.baseIndex(r.Base.SHA256)
	if err != nil {
		e.log.Error("workspace base has no index; saving its whole filesystem", "workspace", id, "err", err)
		return save.BaseRef{}, nil, time.Time{}
	}
	return r.Base, idx, r.trustBefore(time.Now())
}

func (e *Engine) GetSave(ctx context.Context, id string) (*Save, error) {
	sv, err := e.store.GetSave(ctx, id)
	if err != nil {
		return nil, err
	}
	if sv.State == store.SavePending {
		return nil, ErrNotFound
	}
	return e.toSave(sv), nil
}

// DeleteSave hides a save: it can no longer be resumed or copied, but its files
// are kept for the retention window so it can be undeleted. Deleting an already
// deleted save does nothing.
func (e *Engine) DeleteSave(ctx context.Context, id string) error {
	sv, err := e.store.GetSave(ctx, id)
	if err != nil {
		return err
	}
	if sv.Auto {
		return errAutoSave(id)
	}
	switch sv.State {
	case store.SavePending:
		return ErrNotFound
	case store.SaveDeleted:
		return nil
	}
	if sv.Pinned {
		return fmt.Errorf("%w: save %s is pinned; unpin it first", ErrConflict, id)
	}
	return e.store.SoftDeleteSave(ctx, id, e.cfg.Now())
}

// PinSave pins (or with pinned false, unpins) a save: pruning keeps a pinned
// save, and delete refuses it. Pinning a pinned save does nothing.
func (e *Engine) PinSave(ctx context.Context, id string, pinned bool) (*Save, error) {
	sv, err := e.store.GetSave(ctx, id)
	if err != nil {
		return nil, err
	}
	if sv.Auto {
		return nil, errAutoSave(id)
	}
	switch sv.State {
	case store.SavePending:
		return nil, ErrNotFound
	case store.SaveDeleted:
		if pinned {
			return nil, fmt.Errorf("%w: save %s is deleted; undelete it first", ErrConflict, id)
		}
	}
	if sv.Pinned != pinned {
		if err := e.store.SetPinned(ctx, id, pinned); err != nil {
			return nil, err
		}
	}
	return e.GetSave(ctx, id)
}

// UndeleteSave brings back a deleted save within its retention window.
// Undeleting a save that is not deleted does nothing.
func (e *Engine) UndeleteSave(ctx context.Context, id string) (*Save, error) {
	sv, err := e.store.GetSave(ctx, id)
	if err != nil {
		return nil, err
	}
	switch sv.State {
	case store.SavePending:
		return nil, ErrNotFound
	case store.SaveDeleted:
		if e.cfg.Now().After(sv.DeletedAt.Add(e.cfg.Retention)) {
			return nil, fmt.Errorf("%w: save %s is past its retention window and is being purged", ErrConflict, id)
		}
		state := store.SaveReady
		if _, err := os.Stat(filepath.Join(e.saveDir(id), save.ManifestFile)); err != nil {
			state = store.SaveMissing
		}
		if err := e.store.RestoreSave(ctx, id); err != nil {
			return nil, err
		}
		if state == store.SaveMissing {
			if err := e.store.SetSaveState(ctx, id, state); err != nil {
				return nil, err
			}
		}
	}
	return e.GetSave(ctx, id)
}

// VerifySave re-checks one save's files against its manifest and records the
// result: ready saves that fail become corrupt; a corrupt save that passes again
// (for example after its files were restored from a backup) becomes ready.
func (e *Engine) VerifySave(ctx context.Context, id string) (*Save, error) {
	return e.verifySave(ctx, id, map[string]bool{})
}

// verifySave is VerifySave; seen carries the bases already verified in this
// run, so a scrub hashes a base shared by many saves once.
func (e *Engine) verifySave(ctx context.Context, id string, seen map[string]bool) (*Save, error) {
	sv, err := e.store.GetSave(ctx, id)
	if err != nil {
		return nil, err
	}
	switch sv.State {
	case store.SavePending:
		return nil, ErrNotFound
	case store.SaveReady, store.SaveCorrupt, store.SaveMissing:
		if e.remoteOn() && sv.Uploaded {
			// missing or damaged here: the copy in object storage stands in
			_, statErr := os.Stat(filepath.Join(e.saveDir(id), save.ManifestFile))
			_, verr := e.verify(e.saveDir(id))
			if statErr != nil || verr != nil {
				if _, err := e.fetch(ctx, id); err != nil {
					e.log.Error("could not fetch save from object storage", "save", id, "err", err)
				}
			}
		}
		state := store.SaveReady
		if _, err := os.Stat(filepath.Join(e.saveDir(id), save.ManifestFile)); err != nil {
			state = store.SaveMissing
		} else if err := e.verifyWithBase(ctx, id, seen); errors.Is(err, errBaseMissing) {
			e.log.Error("scrub: save's base is missing", "save", id, "err", err)
			state = store.SaveMissing
		} else if err != nil {
			if !errors.Is(err, save.ErrCorrupt) {
				return nil, err
			}
			e.log.Error("scrub: save failed verification", "save", id, "err", err)
			state = store.SaveCorrupt
		}
		if state != sv.State {
			if err := e.store.SetSaveState(ctx, id, state); err != nil {
				return nil, err
			}
		}
	}
	return e.GetSave(ctx, id)
}

// verifyWithBase checks a save's files and every byte of its base.
func (e *Engine) verifyWithBase(ctx context.Context, id string, seen map[string]bool) error {
	m, err := e.verify(e.saveDir(id))
	if err != nil {
		return err
	}
	return e.checkBase(ctx, m, seen)
}

// Scrub verifies every save that could be restored, so damage is found by the
// engine instead of by the next resume. It returns how many saves it checked
// and how many are not ready afterwards.
func (e *Engine) Scrub(ctx context.Context) (checked, bad int, err error) {
	all, err := e.store.AllSaves(ctx)
	if err != nil {
		return 0, 0, err
	}
	seen := map[string]bool{} // each base hashed once per scrub, however many saves share it
	for _, sv := range all {
		if ctx.Err() != nil {
			return checked, bad, ctx.Err()
		}
		if sv.State != store.SaveReady && sv.State != store.SaveCorrupt && sv.State != store.SaveMissing {
			continue
		}
		got, err := e.verifySave(ctx, sv.ID, seen)
		if err != nil {
			return checked, bad, err
		}
		checked++
		if got.State != store.SaveReady {
			bad++
		}
	}
	return checked, bad, nil
}

// PurgeExpired permanently removes deleted saves whose retention window has
// ended. The folder goes first, then the record, so a crash in between leaves a
// record that the next purge finishes.
func (e *Engine) PurgeExpired(ctx context.Context) (int, error) {
	expired, err := e.store.DeletedBefore(ctx, e.cfg.Now().Add(-e.cfg.Retention))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, sv := range expired {
		if err := e.deleteRemote(ctx, sv.ID); err != nil {
			return n, fmt.Errorf("purge save %s from object storage: %w", sv.ID, err)
		}
		if err := os.RemoveAll(e.saveDir(sv.ID)); err != nil {
			return n, err
		}
		if err := e.cfg.Failpoints.Check(failpoint.PurgeAfterRemove); err != nil {
			return n, err
		}
		if err := e.store.DeleteSave(ctx, sv.ID); err != nil {
			return n, err
		}
		n++
		e.log.Info("purged deleted save", "save", sv.ID, "deleted_at", sv.DeletedAt)
	}
	if _, err := e.gcBases(ctx); err != nil {
		e.log.Error("removing unused bases", "err", err)
	}
	// deleted workspaces' activity logs go with the same window
	if _, err := e.events.Purge(ctx, e.cfg.Now().Add(-e.cfg.Retention)); err != nil {
		e.log.Error("activity log: purge", "err", err)
	}
	return n, nil
}

func (e *Engine) ListSaves(ctx context.Context, workspaceID string) ([]Save, error) {
	_, werr := e.store.GetWorkspace(ctx, workspaceID)
	if werr != nil && !errors.Is(werr, store.ErrNotFound) {
		return nil, werr
	}
	svs, err := e.store.ListSaves(ctx, workspaceID)
	if err != nil {
		return nil, err
	}
	// a workspace this server never had can still have saves here (made on
	// another server, learned from object storage): only no saves is not found
	if werr != nil && len(svs) == 0 {
		return nil, werr
	}
	out := make([]Save, 0, len(svs))
	for i := range svs {
		out = append(out, *e.toSave(&svs[i]))
	}
	return out, nil
}

// saveForKey returns the save a request key already made, nil if the key is
// unused, or an error if it was used for another workspace or is in progress.
func (e *Engine) saveForKey(ctx context.Context, key, workspaceID string) (*Save, error) {
	sv, err := e.store.SaveByRequestKey(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if sv.WorkspaceID != workspaceID {
		return nil, fmt.Errorf("%w: idempotency key was already used for a different request", ErrConflict)
	}
	if sv.State == store.SavePending {
		return nil, fmt.Errorf("%w: a request with this idempotency key is still in progress", ErrConflict)
	}
	return e.toSave(sv), nil
}

// readySave loads a save to restore and checks that this engine's runtime
// can restore it. Every byte is verified before anything uses it, but its
// filesystem and base only by the restore itself (restoreInto), alongside
// extraction: what is left is returned as later.
func (e *Engine) readySave(ctx context.Context, saveID string) (*store.Save, *save.Manifest, unchecked, error) {
	return e.readySaveFor(ctx, saveID, 1)
}

// readySaveFor is readySave for restores that extract the save n times: more
// than once, it is verified once up front instead of by every extraction.
func (e *Engine) readySaveFor(ctx context.Context, saveID string, n int) (*store.Save, *save.Manifest, unchecked, error) {
	sv, m, later, err := e.loadSave(ctx, saveID, n == 1)
	if err != nil {
		return nil, nil, unchecked{}, err
	}
	if m.Kind == save.Full && m.Runtime != e.cfg.Runtime.Name() {
		return nil, nil, unchecked{}, fmt.Errorf("%w: full save made by runtime %q cannot restore on %q", ErrConflict, m.Runtime, e.cfg.Runtime.Name())
	}
	return sv, m, later, nil
}

// unchecked is what a restore must still verify of a save while it extracts
// it: its filesystem file (hashed as it is read) and its base. Neither is
// used before the check passes.
type unchecked struct {
	fs   *save.File
	base bool
}

// verifiedSave loads a ready save, fetching it from object storage if it is
// not here, and verifies every byte of it and of its base.
func (e *Engine) verifiedSave(ctx context.Context, saveID string) (*store.Save, *save.Manifest, error) {
	sv, m, _, err := e.loadSave(ctx, saveID, false)
	return sv, m, err
}

// loadSave is verifiedSave; with deferChecks, the save's filesystem file and
// its base are left to the caller, as returned.
func (e *Engine) loadSave(ctx context.Context, saveID string, deferChecks bool) (*store.Save, *save.Manifest, unchecked, error) {
	var later unchecked
	sv, err := e.store.GetSave(ctx, saveID)
	if errors.Is(err, store.ErrNotFound) {
		// another server may have uploaded it after this one started
		if lerr := e.learnRemote(ctx, saveID); lerr != nil {
			return nil, nil, unchecked{}, lerr
		}
		sv, err = e.store.GetSave(ctx, saveID)
	}
	if err != nil {
		return nil, nil, unchecked{}, err
	}
	if sv.Auto && !isInternal(ctx) { // the engine restores its own (a warm save)
		return nil, nil, unchecked{}, errAutoSave(saveID)
	}
	switch sv.State {
	case store.SaveReady:
	case store.SavePending:
		return nil, nil, unchecked{}, ErrNotFound
	case store.SaveCorrupt:
		return nil, nil, unchecked{}, fmt.Errorf("%w: save %s failed verification earlier", ErrCorrupt, saveID)
	case store.SaveDeleted:
		return nil, nil, unchecked{}, fmt.Errorf("%w: save %s is deleted; undelete it first", ErrConflict, saveID)
	default:
		return nil, nil, unchecked{}, fmt.Errorf("%w: save %s is %s", ErrConflict, saveID, sv.State)
	}
	start := time.Now()
	m, err := e.ensureLocal(ctx, sv)
	if err != nil {
		return nil, nil, unchecked{}, err
	}
	fetched := time.Since(start)
	// the base its filesystem is a delta against is checked while the save's
	// own files are (both are mostly hashing: separate cores)
	var baseErr error
	baseDone := make(chan struct{})
	hdr, herr := save.ReadManifest(e.saveDir(saveID))
	switch {
	case herr != nil:
		close(baseDone) // verify reports the unreadable manifest
	case deferChecks:
		close(baseDone)
		later.base = hdr.Base != nil
	default:
		go func() { defer close(baseDone); baseErr = e.checkBase(ctx, hdr, nil) }()
	}
	if m == nil { // already here: verified before every restore
		if fs := hdrFS(hdr, herr); deferChecks && fs != nil {
			m, err = e.verifyNowExcept(e.saveDir(saveID), fs)
			if err == nil {
				later.fs = m.FilesystemFile()
			}
		} else {
			m, err = e.verifyNow(e.saveDir(saveID))
		}
	} // else just downloaded, verified as it was put in place: not read again
	<-baseDone
	if errors.Is(err, save.ErrCorrupt) && e.remoteOn() && sv.Uploaded {
		// damaged here, intact in object storage: fetch it again
		e.log.Error("save failed verification; fetching it again from object storage", "save", saveID, "err", err)
		if fm, ferr := e.fetch(ctx, saveID); ferr == nil {
			m, err, later.fs = fm, nil, nil
			if deferChecks {
				later.base = m.Base != nil
			} else {
				baseErr = e.checkBase(ctx, m, nil) // the base the verified manifest names
			}
		}
	}
	if err == nil {
		err = baseErr
		if errors.Is(err, errBaseMissing) {
			return nil, nil, unchecked{}, fmt.Errorf("%w: save %s needs its base, which is not here and could not be fetched now (%v); try again later", ErrConflict, saveID, err)
		}
	}
	if err != nil {
		if errors.Is(err, save.ErrCorrupt) {
			e.log.Error("save failed verification", "save", saveID, "err", err)
			_ = e.store.SetSaveState(ctx, saveID, store.SaveCorrupt)
		}
		return nil, nil, unchecked{}, err
	}
	// where a restore's time goes, for tuning on real hardware (with "restored")
	e.log.Info("save ready", "save", saveID, "fetch_ms", fetched.Milliseconds(),
		"verify_ms", (time.Since(start) - fetched).Milliseconds(), "size", sv.Size)
	return sv, m, later, nil
}

// baseSHA is the save's base, "" if it has none.
func baseSHA(m *save.Manifest) string {
	if m.Base == nil {
		return ""
	}
	return m.Base.SHA256
}

// hdrFS is the filesystem file a readable manifest names, else nil.
func hdrFS(m *save.Manifest, err error) *save.File {
	if err != nil {
		return nil
	}
	return m.FilesystemFile()
}

// resume restores a workspace to one of its saves: the filesystem, and for a
// full save its memory and processes. Anything written since the save is lost.
func (e *Engine) resume(ctx context.Context, saveID string, opts ResumeOptions) (*Workspace, error) {
	sv, m, later, err := e.readySave(ctx, saveID)
	if err != nil {
		return nil, err
	}
	release, err := e.heavy(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	id := sv.WorkspaceID
	if err := e.wake(ctx, id); err != nil {
		return nil, err
	}
	e.touch(id)
	l := e.lock(id)
	if err := l.lockAlone(ctx, e.cfg.ExclusiveWait, "resume"); err != nil {
		return nil, err
	}
	defer l.Unlock()
	w, err := e.liveWorkspace(ctx, id)
	if err != nil {
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if _, gerr := e.store.GetWorkspace(ctx, id); errors.Is(gerr, store.ErrNotFound) {
			// never known here: its save came through the bucket
			if !opts.Adopt {
				return nil, fmt.Errorf("%w: workspace %s is not known on this server (its save came from another one): resume with adopt if that server is gone, or copy the save", ErrConflict, id)
			}
			return e.adopt(ctx, saveID, id, m, later)
		}
		return nil, fmt.Errorf("%w: workspace %s was deleted; copy the save instead", ErrConflict, id)
	}
	spec, err := e.runtimeSpec(w)
	if err != nil {
		return nil, err
	}
	if err := e.store.SetWorkspaceState(ctx, id, store.Resuming); err != nil {
		return nil, err
	}
	if err := e.cfg.Runtime.Stop(ctx, spec); err != nil {
		return nil, err
	}
	ws, err := specOf(w)
	if err != nil {
		return nil, err
	}
	if err := e.restoreInto(ctx, spec, ws, saveID, m, later, failpoint.ResumeBeforeSwap); err != nil {
		if !failpoint.Crashed(err) {
			_ = e.store.SetWorkspaceState(ctx, id, store.Running)
		}
		return nil, err
	}
	if err := e.cfg.Failpoints.Check(failpoint.ResumeAfterSwap); err != nil {
		return nil, err
	}
	if err := e.store.SetBaseSave(ctx, id, saveID); err != nil {
		return nil, err
	}
	if err := e.store.SetWorkspaceState(ctx, id, store.Running); err != nil {
		return nil, err
	}
	if m.Kind == save.Full {
		e.probeAfterRestore(id) // its connections came back from memory
	}
	return e.GetWorkspace(ctx, id)
}

// restoreInto extracts a save's filesystem next to the workspace's current one,
// swaps it in, then starts the workspace (restoring memory for a full save).
// A crash at any point leaves either the old or the new filesystem in place;
// recovery finishes the swap or rolls it back.
//
// What readySave left unchecked (later) is checked here before the swap: the
// base on another core while extracting, the filesystem file as it is
// extracted. If either fails, the extracted copy is discarded and the save is
// checked in full (verifiedSave), which repairs it from object storage or
// refuses it and marks it corrupt, as before any restore.
func (e *Engine) restoreInto(ctx context.Context, spec runtime.Spec, ws Spec, saveID string, m *save.Manifest, later unchecked, beforeSwap string) error {
	root, next, prev := e.volume(spec.ID, "rootfs", ws), e.volume(spec.ID, "rootfs.next", ws), e.volume(spec.ID, "rootfs.prev", ws)
	if err := e.needSpace("restoring the save", restoreSize(m)); err != nil {
		return err
	}
	start := time.Now()
	var baseErr error
	baseDone := make(chan struct{})
	if _, serr := os.Stat(e.basePath(baseSHA(m))); later.base && serr != nil {
		// not here: fetched (and checked) before extraction, which reads it
		close(baseDone)
		if baseErr = e.checkBase(ctx, m, nil); baseErr != nil {
			// the same refusal (or repair) as before any restore
			_, full, ferr := e.recheckSave(ctx, saveID)
			if ferr != nil {
				return ferr
			}
			return e.restoreInto(ctx, spec, ws, saveID, full, unchecked{}, beforeSwap)
		}
	} else if later.base {
		go func() { defer close(baseDone); baseErr = e.checkBase(ctx, m, nil) }()
	} else {
		close(baseDone)
	}
	extracted, err := e.extractSave(saveID, m, next, ws, later.fs)
	if errors.Is(err, ErrInsufficientStorage) && next.image {
		// A save of a full disk can need a few more blocks than it had once
		// extracted into a fresh filesystem, which allocates differently. Give
		// it that room rather than strand the save: the workspace comes back
		// exactly as full as it was.
		next.sizeMB += max(64, next.sizeMB/16)
		e.log.Info("save needs more room than its disk once extracted; growing the disk", "save", saveID, "disk_mb", next.sizeMB)
		extracted, err = e.extractSave(saveID, m, next, ws, later.fs)
	}
	<-baseDone
	if later != (unchecked{}) && (errors.Is(err, save.ErrCorrupt) || baseErr != nil) {
		_ = next.remove()
		e.log.Warn("save failed its check while restoring; checking it in full", "save", saveID, "err", errors.Join(err, baseErr))
		_, full, ferr := e.recheckSave(ctx, saveID)
		if ferr != nil {
			return ferr
		}
		return e.restoreInto(ctx, spec, ws, saveID, full, unchecked{}, beforeSwap)
	}
	if err != nil {
		return noSpace(err)
	}
	extractTook := time.Since(start)
	if err := e.cfg.Failpoints.Check(beforeSwap); err != nil {
		return err
	}
	if root.exists() {
		if err := root.renameTo(prev); err != nil {
			return err
		}
	}
	if err := next.renameTo(root); err != nil {
		return err
	}
	if err := root.attach(); err != nil {
		return err
	}
	_ = prev.remove()
	// which base the filesystem now in place came from: only now, so a crash
	// before leaves the older record, which only makes the next save slower
	if err := e.cfg.Failpoints.Check(failpoint.RestoreBeforeBaseRecord); err != nil {
		return err
	}
	if m.Base != nil {
		err = e.writeBaseRecord(spec.ID, *m.Base, extracted, save.ChangeTimeMargin(root.path))
	} else {
		err = e.removeBaseRecord(spec.ID)
	}
	if err != nil {
		e.log.Warn("could not record workspace base", "workspace", spec.ID, "err", err)
	}

	swapTook := time.Since(start) - extractTook
	if m.Kind == save.Full {
		err = e.cfg.Runtime.Restore(ctx, spec, filepath.Join(e.saveDir(saveID), save.MemoryDir))
	} else {
		err = e.cfg.Runtime.Start(ctx, spec)
	}
	if err == nil {
		e.log.Info("restored", "save", saveID, "workspace", spec.ID, "kind", string(m.Kind),
			"extract_ms", extractTook.Milliseconds(), "swap_ms", swapTook.Milliseconds(),
			"start_ms", (time.Since(start) - extractTook - swapTook).Milliseconds())
	}
	return err
}

// recheckSave is verifiedSave for a save that failed a check during a
// restore, one restore at a time per save: copies extracting the same save
// at once must not each fetch it again over one another.
func (e *Engine) recheckSave(ctx context.Context, saveID string) (*store.Save, *save.Manifest, error) {
	mu, _ := e.recheck.LoadOrStore(saveID, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	defer mu.(*sync.Mutex).Unlock()
	return e.verifiedSave(ctx, saveID)
}

// restoreSize is how much a save's filesystem takes to restore, about.
func restoreSize(m *save.Manifest) int64 {
	var n int64
	for _, f := range m.Files {
		if f.Name == save.RootfsFile || f.Name == save.DeltaFile {
			n += f.Size
		}
	}
	if m.Base != nil {
		n += m.Base.Size
	}
	return n
}

// extractSave builds the save's filesystem in v, unmounted when done, and
// returns when extraction finished. A save with a base is its base, then its
// delta (the caller verified both, except fs if set: that file is hashed as
// it is read, and a mismatch is save.ErrCorrupt). On failure nothing of v is
// left.
func (e *Engine) extractSave(saveID string, m *save.Manifest, v volume, ws Spec, fs *save.File) (time.Time, error) {
	if err := v.remove(); err != nil {
		return time.Time{}, err
	}
	var extracted time.Time
	layer := m.Base != nil && e.overlayErr == nil
	if m.Kind == save.Full {
		// a checkpoint restores only onto the kind of filesystem it was taken on
		// (sharing only switched off still restores it, on its shared root)
		if m.Layered && !layer {
			if err := e.hostOverlay(); err != nil {
				return time.Time{}, fmt.Errorf("%w: this full save was made where workspaces share their template's files, which this server cannot do (%v); restore it on such a server, or restore a quick save", ErrConflict, err)
			}
		}
		layer = m.Layered
	}
	if layer {
		if _, rerr := e.ensureRoot(m.Base.SHA256); rerr == nil {
			v.lower = m.Base.SHA256 // the save's changes on the base's shared root
		} else if m.Layered {
			return time.Time{}, fmt.Errorf("full save made on a layered filesystem: %w", rerr)
		} else {
			e.log.Warn("base cannot be shared; copying it", "base", m.Base.SHA256, "err", rerr)
		}
	}
	t0 := time.Now()
	err := v.prepare()
	t1 := time.Now()
	if err == nil && v.lower != "" {
		extracted = time.Now() // every file from the base is older than this
		err = e.untarFile(filepath.Join(e.saveDir(saveID), save.DeltaFile), v.path, fs, save.ApplyDelta)
	} else if err == nil && m.Base != nil {
		extracted, err = e.extractWithBase(saveID, m, v.path, fs)
	} else if err == nil {
		err = e.untarFile(filepath.Join(e.saveDir(saveID), save.RootfsFile), v.path, fs, save.UntarDir)
	}
	err = diskFull(err, ws)
	t2 := time.Now()
	if err == nil {
		err = v.release()
	}
	if err != nil {
		_ = v.remove()
	}
	// with "restored": which part of extraction a slow restore waited on
	e.log.Info("extracted", "save", saveID, "prepare_ms", t1.Sub(t0).Milliseconds(),
		"apply_ms", t2.Sub(t1).Milliseconds(), "release_ms", time.Since(t2).Milliseconds())
	return extracted, err
}

// extractWithBase is the base, then the delta; it returns when the base was
// in place (see save.ExtractWithBase). The delta is checked as it is read if
// fs is set.
func (e *Engine) extractWithBase(saveID string, m *save.Manifest, dir string, fs *save.File) (time.Time, error) {
	base, err := os.Open(e.basePath(m.Base.SHA256))
	if err != nil {
		return time.Time{}, err
	}
	defer base.Close()
	var extracted time.Time
	err = e.untarFile(filepath.Join(e.saveDir(saveID), save.DeltaFile), dir, fs, func(delta io.Reader, dir string, deltaMax int64) error {
		var xerr error
		extracted, xerr = save.ExtractWithBase(base, m.Base.Size, delta, deltaMax, dir)
		return xerr
	})
	return extracted, err
}

// untarFile extracts the tar at path into dir, its content bounded by its
// size. If check is set, the file is hashed as it is read (on another core)
// and compared with it: damage is reported as such whatever else extraction
// made of the damaged bytes.
func (e *Engine) untarFile(path, dir string, check *save.File, extract func(io.Reader, string, int64) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if check == nil {
		return extract(f, dir, info.Size())
	}
	c := save.NewCheckingReader(f, *check)
	err = extract(c, dir, info.Size())
	if cerr := c.Check(); cerr != nil {
		return cerr
	}
	e.verified.Add(check.Size)
	return err
}

// copy makes count new workspaces from one save. Each copy has its own ID and
// identity; the original workspace is untouched.
//
// requestKey, if set, makes the request idempotent: copy i is created with key
// "<requestKey>#i", so a retry returns the copies already made and creates only
// the ones a crash prevented.
func (e *Engine) copy(ctx context.Context, saveID string, count int, requestKey string) ([]Workspace, error) {
	if count < 1 || count > MaxCopies {
		return nil, fmt.Errorf("%w: count must be between 1 and %d", ErrInvalid, MaxCopies)
	}
	if err := e.checkKeyQuota(ctx); err != nil {
		return nil, err
	}
	sv, m, later, err := e.readySaveFor(ctx, saveID, count)
	if err != nil {
		return nil, err
	}
	release, err := e.heavy(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	// the original workspace's records, or (a save made on another server)
	// what its manifest says about it
	var srcName string
	var spec Spec
	if src, err := e.store.GetWorkspace(ctx, sv.WorkspaceID); err == nil {
		srcName = src.Name
		if spec, err = specOf(src); err != nil {
			return nil, err
		}
	} else if errors.Is(err, store.ErrNotFound) && m.Workspace != nil {
		srcName = m.Workspace.Name
		if err := json.Unmarshal(m.Workspace.Spec, &spec); err != nil {
			return nil, fmt.Errorf("%w: save %s describes its workspace unreadably: %v", ErrCorrupt, saveID, err)
		}
	} else if errors.Is(err, store.ErrNotFound) {
		srcName = sv.WorkspaceID // an older save from elsewhere: default settings
	} else {
		return nil, err
	}
	// every copy gets the original's settings: the caller must be allowed them
	if err := e.checkPolicy(ctx, "copy", sv.WorkspaceID, spec.User, askedOf(spec), nil); err != nil {
		return nil, err
	}
	e.diskFor(&spec) // the copy keeps the original's size, in this engine's kind of disk

	out := make([]Workspace, 0, count)
	// Every copy is recorded first (so recovery finishes or undoes it after a
	// crash), then built: up to copyParallel at once, since each is mostly
	// writing its own filesystem. Results keep the order asked for.
	type slot struct {
		w    *store.Workspace
		cs   Spec
		done *Workspace
		err  error
	}
	slots := make([]slot, count)
	for i := 0; i < count; i++ {
		key := ""
		if requestKey != "" {
			key = fmt.Sprintf("%s#%d", requestKey, i)
			existing, err := e.workspaceForKey(ctx, key, saveID)
			if err != nil {
				return out, err
			}
			if existing != nil {
				slots[i].done = existing
				continue
			}
		}
		id := newID("ws")
		cs := spec
		if len(cs.Secrets) > 0 {
			// its own placeholders: one copied out of another workspace (or held
			// in the memory of a process restored from the save) means nothing here
			cs.Placeholders = map[string]string{}
			for _, name := range cs.Secrets {
				cs.Placeholders[name] = newPlaceholder()
			}
		}
		w, err := e.insertWorkspace(ctx, id, fmt.Sprintf("%s-copy-%d", srcName, i+1), cs, saveID, key)
		if err != nil {
			slots[i].err = err
			count = i // nothing after it was recorded
			break
		}
		slots[i].w, slots[i].cs = w, cs
	}
	build := func(sl *slot) {
		rs, err := e.runtimeSpec(sl.w)
		if err == nil {
			err = os.MkdirAll(e.workspaceDir(sl.w.ID), 0o700)
		}
		if err == nil {
			err = e.restoreInto(ctx, rs, sl.cs, saveID, m, later, failpoint.CopyBeforeRunning)
		}
		if err == nil {
			err = e.store.SetWorkspaceState(ctx, sl.w.ID, store.Running)
		}
		if err == nil {
			sl.done, err = e.GetWorkspace(ctx, sl.w.ID)
		}
		if err != nil && !failpoint.Crashed(err) {
			e.discardCreated(context.WithoutCancel(ctx), sl.w, false)
		}
		sl.err = err
	}
	sem := make(chan struct{}, copyParallel)
	var wg sync.WaitGroup
	for i := range slots[:count] {
		if slots[i].w == nil {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(sl *slot) {
			defer wg.Done()
			defer func() { <-sem }()
			build(sl)
		}(&slots[i])
	}
	wg.Wait()
	var firstErr error
	for i := range slots {
		switch {
		case slots[i].done != nil:
			out = append(out, *slots[i].done)
		case slots[i].err != nil && firstErr == nil:
			firstErr = slots[i].err
		}
	}
	if firstErr != nil {
		return out, firstErr
	}
	return out, nil
}

// --- recovery ---

// recover brings the data folder back to a consistent state after a crash:
// half-written saves are discarded, interrupted resumes are finished or rolled
// back, and every live workspace is started.
func (e *Engine) recover(ctx context.Context) error {
	e.cleanupBases()
	if err := e.recoverHolds(ctx); err != nil {
		return err
	}
	if n, err := save.CleanupTemp(e.savesDir()); err != nil {
		return err
	} else if n > 0 {
		e.log.Info("removed half-written saves", "count", n)
	}

	// Saves: pending ones were never published; ready ones must still exist.
	saves, err := e.store.AllSaves(ctx)
	if err != nil {
		return err
	}
	for _, sv := range saves {
		_, statErr := os.Stat(filepath.Join(e.saveDir(sv.ID), save.ManifestFile))
		switch {
		case sv.State == store.SavePending && statErr == nil:
			// committed to disk, crashed before it was marked ready: publish it if
			// its own files verify. Only damage to those discards it: a base that
			// is missing or unreachable now, or damaged, is a reason to mark it
			// so, not to delete a save that may still be restored later.
			m, err := e.verify(e.saveDir(sv.ID))
			if err != nil && !errors.Is(err, save.ErrCorrupt) {
				e.log.Error("could not check a save committed before a crash; it stays pending", "save", sv.ID, "err", err)
				continue
			}
			if err == nil {
				if err := e.store.MarkSaveReady(ctx, sv.ID, m.Size()); err != nil {
					return err
				}
				// the base is checked here only, never fetched: recovery must
				// not wait on object storage. With a store, a base missing or
				// damaged here is fetched by the next verify or restore.
				state := store.SaveReady
				if m.Base != nil {
					if berr := e.verifyBase(m.Base); errors.Is(berr, save.ErrCorrupt) && !e.remoteOn() {
						state = store.SaveCorrupt
					} else if berr != nil {
						state = store.SaveMissing
					}
				}
				if state != store.SaveReady {
					e.log.Error("save committed before a crash cannot be restored until its base is back", "save", sv.ID, "state", state)
					if err := e.store.SetSaveState(ctx, sv.ID, state); err != nil {
						return err
					}
				}
				e.log.Info("published save committed before a crash", "save", sv.ID)
				continue
			}
			fallthrough
		case sv.State == store.SavePending:
			_ = os.RemoveAll(e.saveDir(sv.ID))
			if err := e.store.DeleteSave(ctx, sv.ID); err != nil {
				return err
			}
		case sv.State == store.SaveReady && statErr != nil:
			e.log.Error("save folder missing", "save", sv.ID)
			if err := e.store.SetSaveState(ctx, sv.ID, store.SaveMissing); err != nil {
				return err
			}
		}
	}

	// Workspaces interrupted mid-operation.
	ws, err := e.store.TransitionalWorkspaces(ctx)
	if err != nil {
		return err
	}
	for i := range ws {
		w := &ws[i]
		if paused, err := e.recoverPause(ctx, w); err != nil {
			return err
		} else if paused {
			continue
		}
		if w.State == store.Creating && w.SourceSave != "" {
			if sv, err := e.store.GetSave(ctx, w.SourceSave); err == nil && sv.WorkspaceID == w.ID {
				// an adopt interrupted: the workspace is still its first
				// server's, and adopting it again must stay possible
				e.discardCreated(ctx, w, true)
				e.log.Info("discarded interrupted adopt", "workspace", w.ID)
				continue
			}
			// a copy interrupted before it was handed out: the caller never got it,
			// and a retry with the same idempotency key must be able to make it again
			if err := e.store.SetWorkspaceState(ctx, w.ID, store.Deleted); err != nil {
				return err
			}
			if err := e.store.ReleaseWorkspaceRequestKey(ctx, w.ID); err != nil {
				return err
			}
			if spec, err := specOf(w); err == nil {
				_ = e.removeWorkspaceDir(w.ID, spec)
			}
			e.log.Info("discarded interrupted copy", "workspace", w.ID)
			continue
		}
		spec, err := specOf(w)
		if err != nil {
			return err
		}
		if err := e.finishSwap(w.ID, spec); err != nil {
			return err
		}
		// a template copy cut off mid-extraction
		if err := e.volume(w.ID, "rootfs.new", spec).remove(); err != nil {
			return err
		}
		if err := e.createRootfs(w.ID, spec); err != nil {
			e.log.Error("could not rebuild workspace filesystem", "workspace", w.ID, "err", err)
			empty := spec
			empty.Template = "" // keep the workspace usable, with an empty filesystem of its kind
			if err := e.createRootfs(w.ID, empty); err != nil {
				return err
			}
		}
		e.log.Info("recovered interrupted workspace", "workspace", w.ID, "was", w.State)
		if err := e.store.SetWorkspaceState(ctx, w.ID, store.Running); err != nil {
			return err
		}
	}

	// Start everything that should be running.
	live, err := e.store.ListWorkspaces(ctx)
	if err != nil {
		return err
	}
	for i := range live {
		// every workspace's files must be in place, stopped and paused ones
		// included: they can be read, and the host may have rebooted since
		ws, err := specOf(&live[i])
		if err != nil {
			return err
		}
		if err := e.volume(live[i].ID, "rootfs", ws).attach(); err != nil {
			e.log.Error("could not mount workspace disk", "workspace", live[i].ID, "err", err)
			continue
		}
		if live[i].State != store.Running {
			continue
		}
		spec, err := e.runtimeSpec(&live[i])
		if err != nil {
			return err
		}
		if err := e.cfg.Runtime.Start(ctx, spec); err != nil {
			e.log.Error("could not start workspace after recovery", "workspace", live[i].ID, "err", err)
		}
	}
	return nil
}

// finishSwap completes or rolls back a filesystem swap a crash interrupted.
func (e *Engine) finishSwap(id string, spec Spec) error {
	root, next, prev := e.volume(id, "rootfs", spec), e.volume(id, "rootfs.next", spec), e.volume(id, "rootfs.prev", spec)
	if !root.exists() {
		// crashed between the two renames: the new filesystem is complete, finish
		if next.exists() {
			if err := next.renameTo(root); err != nil {
				return err
			}
		} else if prev.exists() {
			if err := prev.renameTo(root); err != nil {
				return err
			}
		}
	}
	if err := next.remove(); err != nil { // never swapped in: the old filesystem stays
		return err
	}
	return prev.remove()
}

// --- helpers ---

func (e *Engine) liveWorkspace(ctx context.Context, id string) (*store.Workspace, error) {
	w, err := e.store.GetWorkspace(ctx, id)
	if err != nil {
		return nil, err
	}
	if w.State.Hidden() && !(isInternal(ctx) && w.State == store.Warming) {
		return nil, ErrNotFound
	}
	return w, nil
}

// setSavingState records a workspace's state during a save, except for the
// engine's own warming workspace (building a warm save), which stays hidden.
func (e *Engine) setSavingState(ctx context.Context, w *store.Workspace, st store.WorkspaceState) error {
	if w.State == store.Warming && isInternal(ctx) {
		return nil
	}
	return e.store.SetWorkspaceState(ctx, w.ID, st)
}

// saveTime is the creation time of a new save: the engine's clock, but never
// at or before the last one handed out. A wall clock can step back (resynced
// after a laptop sleeps, an NTP step), and saves are ordered by time: for
// rewinding, listing and pruning, which must keep the newest.
func (e *Engine) saveTime() time.Time {
	e.saveTimeMu.Lock()
	defer e.saveTimeMu.Unlock()
	t := e.cfg.Now().UTC()
	if !t.After(e.lastSave) {
		t = e.lastSave.Add(time.Microsecond)
	}
	e.lastSave = t
	return t
}

type internalKey struct{}

// internal marks the engine acting on its own hidden workspaces (building a
// warm save): never reachable from a caller's request.
func internal(ctx context.Context) context.Context {
	return context.WithValue(ctx, internalKey{}, true)
}

func isInternal(ctx context.Context) bool { v, _ := ctx.Value(internalKey{}).(bool); return v }

func (e *Engine) runningWorkspace(ctx context.Context, id string) (*store.Workspace, error) {
	w, err := e.liveWorkspace(ctx, id)
	if err != nil {
		return nil, err
	}
	if w.State == store.Moved {
		return nil, e.movedErr(id)
	}
	if e.overQuota(w) {
		return nil, e.quotaErr(w)
	}
	if w.State != store.Running && !(isInternal(ctx) && w.State == store.Warming) {
		return nil, fmt.Errorf("%w: workspace %s is %s", ErrConflict, id, w.State)
	}
	return w, nil
}

func (e *Engine) runtimeSpec(w *store.Workspace) (runtime.Spec, error) {
	var spec Spec
	if len(w.Spec) > 0 {
		if err := json.Unmarshal(w.Spec, &spec); err != nil {
			return runtime.Spec{}, err
		}
	}
	rs := runtime.Spec{ID: w.ID, Hostname: w.ID, RootDir: e.rootDir(w.ID), Limits: spec.Limits, Network: spec.Network, Egress: effectiveEgress(spec), Docker: spec.Docker}
	if len(rs.Egress) > 0 {
		id, user := w.ID, spec.User
		rs.EgressRefused = func(name string) { go e.noteRefused(id, user, name, "dns") }
	}
	if needsProxy(spec) {
		h, err := e.proxyHandler(w.ID, spec)
		if err != nil {
			return runtime.Spec{}, err
		}
		rs.Proxy, rs.Env, rs.MountDir = h, secretEnv(spec), filepath.Join(e.proxyDir(w.ID), "mount")
	}
	return rs, nil
}

func (e *Engine) workspaceDir(id string) string {
	return filepath.Join(e.cfg.DataDir, "workspaces", id)
}

// hostOverlay reports nil if this host can mount overlays for workspaces
// (folder renames working, failed writes reported to fsync), or why not.
func (e *Engine) hostOverlay() error {
	e.hostOverlayOnce.Do(func() {
		dir := filepath.Join(e.cfg.DataDir, "workspaces")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			e.hostOverlayErr = err
			return
		}
		e.hostOverlayErr = disk.OverlaySupported(dir)
		if e.hostOverlayErr == nil {
			// a kernel whose overlayfs hides failed writes from fsync would lose
			// a workspace's data silently when its host volume fills
			e.hostOverlayErr = disk.OverlayReportsWriteErrors(dir)
		}
	})
	return e.hostOverlayErr
}

func (e *Engine) rootDir(id string) string { return filepath.Join(e.workspaceDir(id), "rootfs") }
func (e *Engine) savesDir() string         { return filepath.Join(e.cfg.DataDir, "saves") }
func (e *Engine) saveDir(id string) string { return filepath.Join(e.savesDir(), id) }

// SaveDir is where a save lives on disk; tests use it to inject corruption.
func (e *Engine) SaveDir(id string) string { return e.saveDir(id) }

// specOf decodes what a workspace was created with.
func specOf(w *store.Workspace) (Spec, error) {
	var spec Spec
	if len(w.Spec) > 0 {
		if err := json.Unmarshal(w.Spec, &spec); err != nil {
			return Spec{}, err
		}
	}
	return spec, nil
}

func toWorkspace(w *store.Workspace) (*Workspace, error) {
	var spec Spec
	if len(w.Spec) > 0 {
		if err := json.Unmarshal(w.Spec, &spec); err != nil {
			return nil, err
		}
	}
	return &Workspace{
		ID: w.ID, Name: w.Name, Owner: w.Owner, State: w.State, Limits: spec.Limits, Network: spec.Network, Egress: spec.Egress, Secrets: spec.Secrets, Docker: spec.Docker, User: spec.User, Labels: spec.Labels, MCP: spec.MCP, Web: spec.Web,
		Quota: spec.Quota, RunSeconds: w.RunTime.Seconds(),
		Template: spec.Template, SourceSave: w.SourceSave, BaseSave: w.BaseSave, CreatedAt: w.CreatedAt, UpdatedAt: w.UpdatedAt,
	}, nil
}

func (e *Engine) toSave(sv *store.Save) *Save {
	out := &Save{ID: sv.ID, WorkspaceID: sv.WorkspaceID, Kind: save.Kind(sv.Kind), State: sv.State, Size: sv.Size, CreatedAt: sv.CreatedAt, Auto: sv.Auto, Uploaded: sv.Uploaded, Parent: sv.Parent, Pinned: sv.Pinned}
	if !sv.DeletedAt.IsZero() {
		d, p := sv.DeletedAt, sv.DeletedAt.Add(e.cfg.Retention)
		out.DeletedAt, out.PurgeAfter = &d, &p
	}
	return out
}

func newID(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}

// needsProxy: the workspace's web traffic goes through the engine's proxy
// (secrets, MCP servers, web rules, or "web" on its allow-list).
func needsProxy(spec Spec) bool {
	if len(spec.Secrets) > 0 || len(spec.MCP) > 0 || spec.MCPGateway || spec.Web != nil {
		return true
	}
	eg, err := runtime.ParseEgress(spec.Egress)
	return err == nil && eg.Web
}

// effectiveEgress is the allow-list a workspace runs with: its own, or for a
// workspace with MCP servers and no allow-list, one that matches nothing, so
// that only the declared servers (through the proxy) are reachable.
func effectiveEgress(spec Spec) []string {
	if (len(spec.MCP) > 0 || spec.MCPGateway) && len(spec.Egress) == 0 {
		return []string{mcpNone}
	}
	return spec.Egress
}

// discardCreated undoes a workspace whose making failed (a copy, or an adopt
// when adopted): whatever was started of it is stopped and its files go. A
// copy is marked deleted and its request key freed, so a retry can make it
// again; an adopted workspace's record goes entirely and this engine's claim
// on it is released, so it stays its first server's and can be adopted again
// (on a server that can restore it). Best effort: what is left behind,
// recovery finishes.
func (e *Engine) discardCreated(ctx context.Context, w *store.Workspace, adopted bool) {
	spec, err := specOf(w)
	if err == nil {
		if rs, err := e.runtimeSpec(w); err == nil {
			_ = e.cfg.Runtime.Stop(ctx, rs) // a half-restored sandbox
		}
		_ = e.removeWorkspaceDir(w.ID, spec)
	}
	if adopted {
		if err := e.store.ForgetWorkspace(ctx, w.ID); err != nil {
			e.log.Warn("could not forget a failed adopt", "workspace", w.ID, "err", err)
		}
		e.releaseOwner(w.ID)
		return
	}
	_ = e.store.SetWorkspaceState(ctx, w.ID, store.Deleted)
	_ = e.store.ReleaseWorkspaceRequestKey(ctx, w.ID)
}
