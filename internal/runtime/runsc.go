package runtime

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AQLD/cairn/internal/failpoint"
)

// Runsc runs each workspace in its own gVisor sandbox, driving runsc directly
// (not through Docker) so Cairn controls exactly how saves and restores happen.
//
// The sandbox runs on the engine's workspace folder with --overlay2=none, so
// the folder on the host stays the source of truth: the file API, quick saves
// and copies all read it directly. A full save is `runsc checkpoint` (memory
// and processes) plus the engine's archive of that folder, taken after the
// checkpoint has stopped the sandbox. A full save restores even after the folder
// has been re-extracted at another path (a copy, or another server).
//
// Lessons from the E0 spike, kept here:
//   - runsc moves a network namespace's address and routes into its own network
//     stack, leaving the namespace bare, so networking is re-applied before every
//     start and every restore.
//   - flags must be identical for checkpoint and restore.
//   - gVisor restores only processes descended from the sandbox's init; anything
//     `runsc exec` started is killed on restore. So every workspace runs
//     cairn-init as process 1, and commands are started by it (see cmd/cairn-init).
type Runsc struct {
	Binary   string // path to runsc: the release new sandboxes boot with
	StateDir string // runsc --root: its record of running sandboxes
	Init     string // path to the cairn-init binary for new sandboxes
	Log      *slog.Logger
	// Releases is the folder holding one subfolder per installed gVisor
	// release (<Releases>/<release>/runsc), searched when a full save made
	// with another release is restored. Default: two levels up from Binary's
	// real path, i.e. /opt/gvisor for /opt/gvisor/<release>/runsc.
	Releases string

	versionMu sync.Mutex
	versions  map[string]string // runsc path -> version

	mu sync.Mutex // serializes network setup
	// guards enforce allow-lists, per workspace ID (egress.go). Upstream, if
	// set, replaces the host's resolvers (tests): for allowed names, and in
	// the resolv.conf of workspaces that name none.
	guards   map[string]*egressGuard
	Upstream []string
	proxies  map[string]*proxyServer // per workspace ID (Spec.Proxy)

	// KillTimeout bounds asking a sandbox to kill a process (default 10 s).
	// A sandbox that does not answer in time is wedged and torn down.
	KillTimeout time.Duration
	// StatusTimeout bounds asking runsc for a sandbox's state (default 15 s).
	StatusTimeout time.Duration
	Failpoints    *failpoint.Set // tests only
}

// NewRunsc returns the gVisor runtime. stateDir must be on local disk and
// survives engine restarts (sandboxes outlive the engine process). init is the
// cairn-init binary (built from cmd/cairn-init for the host's architecture).
func NewRunsc(binary, stateDir, init string) *Runsc {
	return &Runsc{Binary: binary, StateDir: stateDir, Init: init}
}

// initInSandbox is where cairn-init appears inside a workspace: on the sandbox's
// own /dev, so it adds nothing to the workspace's filesystem.
const initInSandbox = "/dev/cairn-init"

// initFile is the workspace's own copy of cairn-init. A running sandbox (and a
// checkpoint of it) depends on exactly this binary, so it is copied per
// workspace and travels inside full saves: an engine upgrade never changes the
// binary under a sandbox or a save.
func initFile(spec Spec) string { return filepath.Join(filepath.Dir(spec.RootDir), "cairn-init") }

const initSaveName = "cairn-init"

func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

func (r *Runsc) Name() string { return "runsc" }

func (r *Runsc) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

// heal restarts a workspace whose sandbox died under it (the host killed it
// for memory, or it crashed). Processes are gone, the filesystem is not: the
// workspace comes back as after a reboot.
func (r *Runsc) heal(ctx context.Context, spec Spec, why string) error {
	r.log().Warn("workspace sandbox is gone; restarting it from its filesystem", "workspace", spec.ID, "reason", why)
	return r.Start(ctx, spec)
}

// Version is the release new sandboxes boot with, recorded in every save.
func (r *Runsc) Version() string { return r.versionOf(r.Binary) }

// versionOf is a runsc binary's release ("release-20261005.0").
func (r *Runsc) versionOf(bin string) string {
	r.versionMu.Lock()
	defer r.versionMu.Unlock()
	if v, ok := r.versions[bin]; ok {
		return v
	}
	v := "unknown"
	if out, err := exec.Command(bin, "--version").Output(); err == nil {
		first := strings.SplitN(string(out), "\n", 2)[0]
		v = strings.TrimSpace(strings.TrimPrefix(first, "runsc version"))
	}
	if r.versions == nil {
		r.versions = map[string]string{}
	}
	r.versions[bin] = v
	return v
}

// --- which runsc runs a sandbox ----------------------------------------------
//
// A checkpoint restores only with the gVisor release that made it, and a
// sandbox must be driven (exec, checkpoint, kill) by the release running it.
// So each workspace records the binary its sandbox runs on; a fresh boot uses
// the current release, a restore the release the checkpoint names. Releases
// are kept side by side (deploy/install-gvisor.sh RELEASE), so upgrading
// gVisor never strands a full save or a paused workspace.

// binaryFile records the real path of the runsc running the workspace's sandbox.
func binaryFile(spec Spec) string { return filepath.Join(filepath.Dir(spec.RootDir), "runsc-binary") }

// versionFile, inside a checkpoint, names the release that made it.
const versionFile = "runsc-version"

// The file API, quick saves and copies change the workspace folder from
// outside the sandbox, so gVisor must revalidate what it caches about it
// ("shared"). Under its default ("exclusive") a program that had read a file
// kept its old size after an API write, and read it truncated (G1.13).
//
// The mode is a sandbox-wide flag that must match between a checkpoint and its
// restore, so each workspace records the mode its sandbox runs with and each
// checkpoint the mode it was made with. Sandboxes and checkpoints from before
// the mode was recorded ran exclusive, and keep it until their next fresh boot.
const (
	fileAccessFile   = "file-access" // in the workspace's folder and in each checkpoint
	fileAccessShared = "shared"
	fileAccessOld    = "exclusive"
)

func fileAccessPath(spec Spec) string {
	return filepath.Join(filepath.Dir(spec.RootDir), fileAccessFile)
}

// fileAccessOf is the mode the workspace's sandbox runs with.
func fileAccessOf(spec Spec) string {
	return readMode(fileAccessPath(spec))
}

func readMode(path string) string {
	if b, err := os.ReadFile(path); err == nil {
		if m := strings.TrimSpace(string(b)); m == fileAccessShared || m == fileAccessOld {
			return m
		}
	}
	return fileAccessOld
}

func setFileAccess(spec Spec, mode string) error {
	tmp := fileAccessPath(spec) + ".tmp"
	if err := os.WriteFile(tmp, []byte(mode+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, fileAccessPath(spec))
}

// binaryFor is the runsc that drives the workspace's sandbox.
func (r *Runsc) binaryFor(spec Spec) string {
	if b, err := os.ReadFile(binaryFile(spec)); err == nil {
		if p := strings.TrimSpace(string(b)); p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return r.Binary
}

// useBinary records bin (by its real path, so relinking runsc to a newer
// release later does not change it) as the workspace's runsc.
func (r *Runsc) useBinary(spec Spec, bin string) error {
	if p, err := exec.LookPath(bin); err == nil {
		bin = p
	}
	if p, err := filepath.EvalSymlinks(bin); err == nil {
		bin = p
	}
	tmp := binaryFile(spec) + ".tmp"
	if err := os.WriteFile(tmp, []byte(bin+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, binaryFile(spec))
}

// release finds the installed runsc of the given version.
func (r *Runsc) release(version string) (string, error) {
	if version == "" || version == r.Version() {
		return r.Binary, nil
	}
	dir := r.Releases
	if dir == "" {
		bin := r.Binary
		if p, err := exec.LookPath(bin); err == nil {
			bin = p
		}
		if p, err := filepath.EvalSymlinks(bin); err == nil {
			bin = p
		}
		dir = filepath.Dir(filepath.Dir(bin))
	}
	candidates, _ := filepath.Glob(filepath.Join(dir, "*", "runsc"))
	for _, c := range candidates {
		if r.versionOf(c) == version {
			return c, nil
		}
	}
	folder := strings.TrimSuffix(strings.TrimPrefix(version, "release-"), ".0")
	return "", fmt.Errorf("%w: this full save was made with gVisor %s, which is not installed in %s (install it with deploy/install-gvisor.sh %s)",
		ErrUnsupported, version, dir, folder)
}

func (r *Runsc) Capabilities() Capabilities {
	return Capabilities{
		Isolation:           true,
		FullSave:            true,
		ResourceLimits:      true, // CPU, memory and process count via cgroups
		DiskLimits:          false,
		NetworkControl:      true,
		PersistentProcesses: true,
		Terminal:            true,
		Preview:             true, // cairn-init connect
		Docker:              true, // capabilities and cgroups of gVisor's own kernel
	}
}

// flags are the global runsc flags for a workspace. They must not change between
// a checkpoint and its restore.
func (r *Runsc) flags(spec Spec) []string {
	f := []string{"--root", r.StateDir, "--overlay2=none", "--file-access=" + fileAccessOf(spec)}
	if !spec.Network {
		f = append(f, "--network=none")
	}
	return f
}

func (r *Runsc) cmd(ctx context.Context, spec Spec, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, r.binaryFor(spec), append(r.flags(spec), args...)...)
}

// run executes a runsc subcommand and returns its error with runsc's own output.
func (r *Runsc) run(ctx context.Context, spec Spec, args ...string) error {
	out, err := r.cmd(ctx, spec, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("runsc %s: %v: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// runDir holds small transient files (exec pid files): /run/cairn, a tmpfs on
// systemd hosts and in containers, else the system's temp folder.
func runDir() string {
	runDirOnce.Do(func() {
		runDirPath = "/run/cairn"
		if err := os.MkdirAll(runDirPath, 0o700); err != nil {
			runDirPath = os.TempDir()
		}
	})
	return runDirPath
}

var (
	runDirOnce sync.Once
	runDirPath string
)

// containerID is the sandbox name for a workspace.
func containerID(spec Spec) string { return "cairn-" + spec.ID }

func bundleDir(spec Spec) string { return filepath.Join(filepath.Dir(spec.RootDir), "bundle") }

// status is runsc's view of a sandbox: "running", "stopped", "paused", or ""
// if it does not exist; "unresponsive" if runsc does not say in time (it
// can block on a sandbox whose sentry no longer answers).
func (r *Runsc) status(ctx context.Context, spec Spec) string {
	limit := r.StatusTimeout
	if limit <= 0 {
		limit = 15 * time.Second
	}
	sctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	if r.Failpoints.Check(failpoint.RunscStateHang) != nil {
		<-sctx.Done()
		if ctx.Err() == nil {
			return "unresponsive"
		}
		return ""
	}
	out, err := r.cmd(sctx, spec, "state", containerID(spec)).Output()
	if err != nil {
		if errors.Is(sctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return "unresponsive"
		}
		return ""
	}
	var st struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(out, &st) != nil {
		return ""
	}
	return st.Status
}

// Start makes sure the workspace's sandbox is running. It is idempotent: the
// engine calls it again after its own restart, when sandboxes may still be up.
func (r *Runsc) Start(ctx context.Context, spec Spec) error {
	switch r.status(ctx, spec) {
	case "paused":
		// frozen for a full save that keeps running when the engine died: its
		// processes are intact, so let them carry on and adopt it
		if err := r.Thaw(ctx, spec); err != nil {
			return err
		}
		return r.firewall(spec)
	case "running":
		// adopted after an engine restart: bring its firewall up to what this
		// engine enforces (only the host side: the sandbox owns its interface)
		return r.firewall(spec)
	case "":
	case "unresponsive":
		r.log().Warn("workspace sandbox does not answer; stopping it from the host", "workspace", spec.ID)
		r.forceStop(spec)
	default:
		_ = r.run(ctx, spec, "delete", "--force", containerID(spec))
	}
	// a fresh boot takes the engine's current cairn-init, gVisor and file mode
	if err := copyExecutable(r.Init, initFile(spec)); err != nil {
		return fmt.Errorf("install cairn-init: %w", err)
	}
	if err := r.useBinary(spec, r.Binary); err != nil {
		return err
	}
	if err := setFileAccess(spec, fileAccessShared); err != nil {
		return err
	}
	if err := r.writeBundle(spec); err != nil {
		return err
	}
	if err := r.netUp(spec); err != nil {
		return err
	}
	if err := r.detached(ctx, spec, "run", "--detach", "--bundle", bundleDir(spec), containerID(spec)); err != nil {
		return err
	}
	return nil
}

// detached runs a runsc command that leaves a sandbox behind. Its stdio goes to
// a log file, never to the engine, so the sandbox cannot hold the engine's pipes.
func (r *Runsc) detached(ctx context.Context, spec Spec, args ...string) error {
	logPath := filepath.Join(filepath.Dir(spec.RootDir), "runsc.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	c := r.cmd(ctx, spec, args...)
	c.Stdin, c.Stdout, c.Stderr = nil, logf, logf
	if err := c.Run(); err != nil {
		tail, _ := os.ReadFile(logPath)
		if len(tail) > 2000 {
			tail = tail[len(tail)-2000:]
		}
		return fmt.Errorf("runsc %s: %v: %s", args[0], err, strings.TrimSpace(string(tail)))
	}
	return nil
}

// killInSandbox asks the sandbox to kill one of its processes (pid 0: all
// of them). It fails only if the sandbox does not answer in time.
func (r *Runsc) killInSandbox(spec Spec, pid int) error {
	limit := r.KillTimeout
	if limit <= 0 {
		limit = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if r.Failpoints.Check(failpoint.RunscKillHang) != nil {
		<-ctx.Done()
		return ctx.Err()
	}
	args := []string{"kill", containerID(spec), "KILL"}
	if pid > 0 {
		args = []string{"kill", "--pid", strconv.Itoa(pid), containerID(spec), "KILL"}
	}
	_ = r.run(ctx, spec, args...) // a process already gone is fine
	return ctx.Err()
}

// watchHostOOM checks a sandbox each time the host's OOM killer has taken
// one of its processes, until stop closes: if it no longer answers, it is
// ended from the host.
func (r *Runsc) watchHostOOM(spec Spec, stop <-chan struct{}) {
	events := r.memoryEvents(spec)
	if events == "" {
		return
	}
	seen := oomKillCount(events)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		n := oomKillCount(events)
		if r.Failpoints.Check(failpoint.RunscHostOOM) != nil {
			n = seen + 1
		}
		if n <= seen {
			continue
		}
		seen = n
		if r.answers(spec) {
			continue
		}
		r.log().Warn("the host's OOM killer left the workspace sandbox unable to answer; stopping it from the host", "workspace", spec.ID)
		r.forceStop(spec)
		return
	}
}

// memoryEvents is the path of the sandbox's cgroup memory.events, from its
// process, or "" if unknown.
func (r *Runsc) memoryEvents(spec Spec) string {
	pid := sandboxPID(spec)
	if pid <= 0 {
		return ""
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "0::"); ok {
			return filepath.Join("/sys/fs/cgroup", rest, "memory.events")
		}
	}
	return ""
}

// oomKillCount is memory.events' oom_kill: processes the host's OOM killer
// has taken in the cgroup.
func oomKillCount(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "oom_kill "); ok {
			n, _ := strconv.Atoi(strings.TrimSpace(v))
			return n
		}
	}
	return 0
}

// answers reports whether the sandbox's sentry still answers a request
// (listing its processes) within 10 s.
func (r *Runsc) answers(spec Spec) bool {
	if r.Failpoints.Check(failpoint.RunscNoAnswer) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return r.cmd(ctx, spec, "ps", containerID(spec)).Run() == nil
}

// forceStop ends a sandbox from the host without its cooperation: its
// processes are killed, then runsc removes what is left.
func (r *Runsc) forceStop(spec Spec) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if pid := sandboxPID(spec); pid > 0 {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	_ = r.run(ctx, spec, "delete", "--force", containerID(spec))
}

// sandboxPID finds a workspace's sandbox process from /proc, without asking
// runsc (which can block on a sandbox that no longer answers); 0 if none.
func sandboxPID(spec Spec) int {
	procs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range procs {
		b, err := os.ReadFile(p)
		if err != nil || !bytes.HasPrefix(b, []byte("runsc-sandbox\x00")) {
			continue
		}
		for _, arg := range strings.Split(strings.TrimRight(string(b), "\x00"), "\x00") {
			if arg == containerID(spec) {
				pid, _ := strconv.Atoi(filepath.Base(filepath.Dir(p)))
				return pid
			}
		}
	}
	return 0
}

func (r *Runsc) Stop(ctx context.Context, spec Spec) error {
	if r.status(ctx, spec) == "" {
		r.netDown(spec)
		return nil
	}
	if r.killInSandbox(spec, 0) != nil {
		r.log().Warn("workspace sandbox does not answer; stopping it from the host", "workspace", spec.ID)
		r.forceStop(spec)
	}
	if err := r.run(ctx, spec, "delete", "--force", containerID(spec)); err != nil && r.status(ctx, spec) != "" {
		return err
	}
	r.netDown(spec)
	return nil
}

// Checkpoint writes memory and processes into dir; the sandbox stops.
func (r *Runsc) Checkpoint(ctx context.Context, spec Spec, dir string) error {
	if err := r.run(ctx, spec, "checkpoint", "--image-path", dir, containerID(spec)); err != nil {
		return err
	}
	_ = r.run(ctx, spec, "delete", "--force", containerID(spec))
	return r.checkpointExtras(spec, dir)
}

// CheckpointFrozen pauses the sandbox, then checkpoints it with
// --leave-running, which leaves a paused sandbox paused (release 20261005:
// files untouched until resume), so the engine can archive the filesystem
// at the same moment. The image restores like any other checkpoint.
func (r *Runsc) CheckpointFrozen(ctx context.Context, spec Spec, dir string) error {
	if err := r.run(ctx, spec, "pause", containerID(spec)); err != nil {
		return err
	}
	if err := r.run(ctx, spec, "checkpoint", "--leave-running", "--image-path", dir, containerID(spec)); err != nil {
		_ = r.Thaw(ctx, spec)
		return err
	}
	if err := r.checkpointExtras(spec, dir); err != nil {
		_ = r.Thaw(ctx, spec)
		return err
	}
	return nil
}

// Thaw resumes a paused sandbox.
func (r *Runsc) Thaw(ctx context.Context, spec Spec) error {
	return r.run(ctx, spec, "resume", containerID(spec))
}

// checkpointExtras records what a restore of the checkpoint in dir needs.
func (r *Runsc) checkpointExtras(spec Spec, dir string) error {
	if err := os.WriteFile(filepath.Join(dir, versionFile), []byte(r.versionOf(r.binaryFor(spec))+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, fileAccessFile), []byte(fileAccessOf(spec)+"\n"), 0o644); err != nil {
		return err
	}
	// the processes in the checkpoint were started by this exact binary
	return copyExecutable(initFile(spec), filepath.Join(dir, initSaveName))
}

// Restore starts the workspace from a checkpoint. The workspace folder must
// already hold the filesystem saved with it (the engine extracts it first).
func (r *Runsc) Restore(ctx context.Context, spec Spec, dir string) error {
	var version string // checkpoints from before versions were recorded: the current release
	if b, err := os.ReadFile(filepath.Join(dir, versionFile)); err == nil {
		version = strings.TrimSpace(string(b))
	}
	bin, err := r.release(version)
	if err != nil {
		return err
	}
	switch r.status(ctx, spec) {
	case "":
	case "unresponsive":
		r.forceStop(spec)
	default:
		_ = r.run(ctx, spec, "delete", "--force", containerID(spec))
	}
	if err := r.useBinary(spec, bin); err != nil {
		return err
	}
	if err := setFileAccess(spec, readMode(filepath.Join(dir, fileAccessFile))); err != nil {
		return err
	}
	if err := copyExecutable(filepath.Join(dir, initSaveName), initFile(spec)); err != nil {
		return fmt.Errorf("checkpoint has no usable cairn-init: %w", err)
	}
	if err := r.writeBundle(spec); err != nil {
		return err
	}
	if err := r.netUp(spec); err != nil {
		return err
	}
	if err := r.detached(ctx, spec, "restore", "--detach", "--image-path", dir, "--bundle", bundleDir(spec), containerID(spec)); err != nil {
		return RestoreRefusal(err)
	}
	return nil
}

// Exec runs one command in the sandbox. A command that times out (or whose
// request is cancelled) is killed inside the sandbox, not just its runsc client.
func (r *Runsc) Exec(ctx context.Context, spec Spec, req ExecRequest) (ExecResult, error) {
	if len(req.Argv) == 0 {
		return ExecResult{}, errors.New("empty command")
	}
	cwd := "/"
	if req.Dir != "" {
		clean := path.Clean("/" + filepath.ToSlash(req.Dir))
		if strings.HasPrefix(path.Clean(req.Dir), "..") {
			return ExecResult{}, fmt.Errorf("working directory %q is outside the workspace", req.Dir)
		}
		cwd = clean
	}
	if st := r.status(ctx, spec); st != "running" {
		if err := r.heal(ctx, spec, "sandbox "+cmp.Or(st, "missing")); err != nil {
			return ExecResult{}, err
		}
	}
	// on tmpfs, not the data volume: a command must run even when that is full
	pidFile := filepath.Join(runDir(), fmt.Sprintf("exec-%s-%d.pid", spec.ID, time.Now().UnixNano()))
	defer os.Remove(pidFile)

	args := []string{"exec", "--cwd", cwd, "--internal-pid-file", pidFile}
	for _, kv := range sandboxEnv(spec, req.Env) {
		args = append(args, "--env", kv)
	}
	if req.TTY != nil {
		args = append(args, containerID(spec), initInSandbox, "terminal", strconv.Itoa(int(req.TTY.Rows)), strconv.Itoa(int(req.TTY.Cols)), "--")
	} else {
		args = append(args, containerID(spec), initInSandbox, "exec", "--")
	}
	args = append(args, req.Argv...)

	runCtx := ctx
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	c := exec.Command(r.binaryFor(spec), append(r.flags(spec), args...)...)
	c.Stdin, c.Stdout, c.Stderr = req.Stdin, req.Stdout, req.Stderr
	// The sandbox holds copies of the output pipes; once the client is gone,
	// do not wait on them forever.
	c.WaitDelay = 5 * time.Second
	if req.TTY != nil && req.Stdin != nil {
		// A terminal's input never ends on its own: copied by exec.Cmd, Wait
		// would wait for it after the shell exits. Hand the process a pipe and
		// feed it here instead; the feeder ends when the terminal closes.
		pr, pw, err := os.Pipe()
		if err != nil {
			return ExecResult{}, err
		}
		defer pr.Close()
		go func() {
			_, _ = io.Copy(pw, req.Stdin)
			pw.Close()
		}()
		c.Stdin = pr
	}
	if err := c.Start(); err != nil {
		return ExecResult{}, err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	// While the command runs, the host's OOM killer may take one of the
	// sentry's processes and leave the sandbox unable to answer; nothing then
	// ends the command. Watch for that, and end such a sandbox from the host:
	// the command then returns as one whose sandbox died, and is healed below.
	watchDone := make(chan struct{})
	defer close(watchDone)
	go r.watchHostOOM(spec, watchDone)

	select {
	case err := <-done:
		res, err := exitResult(c, err)
		// runsc exits 128 when it loses the sandbox mid-command
		if err == nil && res.ExitCode == 128 && r.status(ctx, spec) != "running" {
			if req.Stderr != nil {
				fmt.Fprintln(req.Stderr, "cairn: the workspace was stopped by the host (most likely it ran out of memory) and has been restarted; running processes were lost")
			}
			res.ExitCode = 137
			if herr := r.heal(ctx, spec, "sandbox died during a command"); herr != nil {
				return res, herr
			}
		}
		return res, err
	case <-runCtx.Done():
		// kill the process inside the sandbox, then the client
		wedged := false
		if data, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
				wedged = r.killInSandbox(spec, pid) != nil
			}
		}
		if wedged {
			// the sandbox holds the command's output pipes: end it first
			r.forceStop(spec)
			_ = c.Process.Kill()
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = c.Process.Kill()
			<-done
		}
		res := ExecResult{ExitCode: -1}
		if wedged {
			// The sentry no longer answers: typically the host's OOM killer
			// took one of its processes. Nothing more will run in it, so it
			// is replaced, from its filesystem, like a sandbox that died.
			if req.Stderr != nil {
				fmt.Fprintln(req.Stderr, "cairn: the workspace stopped responding (most likely it ran out of memory) and has been restarted; running processes were lost")
			}
			if herr := r.heal(context.WithoutCancel(ctx), spec, "sandbox stopped answering"); herr != nil {
				return res, herr
			}
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			res.TimedOut = true
			return res, nil
		}
		return res, ctx.Err()
	}
}

func exitResult(c *exec.Cmd, err error) (ExecResult, error) {
	var exitErr *exec.ExitError
	if err == nil || errors.As(err, &exitErr) {
		return ExecResult{ExitCode: c.ProcessState.ExitCode()}, nil
	}
	return ExecResult{}, err
}

// sandboxEnv is the environment of every command: a sane PATH and the
// workspace's identity, plus the caller's variables.
func sandboxEnv(spec Spec, extra map[string]string) []string {
	env := map[string]string{
		"PATH":               "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME":               "/root",
		"LANG":               "C.UTF-8",
		"HOSTNAME":           spec.Hostname,
		"CAIRN_WORKSPACE_ID": spec.ID,
	}
	for k, v := range spec.Env {
		env[k] = v
	}
	if spec.Proxy != nil && spec.Network {
		hostIP, _ := subnet(spec)
		p := fmt.Sprintf("http://%s:%d", hostIP, ProxyPort)
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			env[k] = p
		}
		env["NO_PROXY"], env["no_proxy"] = "localhost,127.0.0.1,::1", "localhost,127.0.0.1,::1"
	}
	for k, v := range extra {
		env[k] = v
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// --- limits -------------------------------------------------------------------

// cgroupPath is the sandbox's cgroup, relative to the engine's own cgroup root.
func cgroupPath(spec Spec) string { return "/cairn/" + containerID(spec) }

// hostMemoryMax is the host's hard limit for a workspace allowed limit bytes.
// The limit itself is enforced inside the sandbox (cairn-init); this is the
// backstop. There is deliberately no memory.high: memory the in-sandbox limit
// does not count (tmpfs, gVisor's own file cache) cannot be reclaimed by the
// host, and once it sits above memory.high every allocation is throttled, so
// the workspace hangs for good. Hitting memory.max instead kills the sandbox,
// which the next command restarts from its files.
func hostMemoryMax(limit int64) int64 { return limit + max(limit/2, 256<<20) }

// --- bundle -------------------------------------------------------------------

// resolvMark starts a resolv.conf the engine wrote: rewritten on every start
// (the host's resolvers can change, and a restored copy may run on another
// host), unlike one the workspace wrote, which is never touched.
const resolvMark = "# written by cairn: this host's resolvers (rewritten on every start)\n"

// legacyResolvConf is what engines up to v0.3.0 wrote: public resolvers,
// which networks that block outside DNS never answer.
const legacyResolvConf = "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"

// writeResolvConf gives a workspace with network on that names no resolver
// (images exported from Docker carry an empty resolv.conf) the host's own.
func (r *Runsc) writeResolvConf(spec Spec) error {
	rc := filepath.Join(spec.RootDir, "etc", "resolv.conf")
	data, err := os.ReadFile(rc)
	ours := err != nil || len(bytes.TrimSpace(data)) == 0 || string(data) == legacyResolvConf || bytes.HasPrefix(data, []byte(resolvMark))
	if !ours {
		return nil
	}
	up := r.Upstream
	if len(up) == 0 {
		up = hostResolvers()
	}
	var b strings.Builder
	b.WriteString(resolvMark)
	for _, a := range up {
		host, _, err := net.SplitHostPort(a)
		if err != nil {
			host = a
		}
		b.WriteString("nameserver " + host + "\n")
	}
	if b.String() == string(data) {
		return nil
	}
	_ = os.MkdirAll(filepath.Dir(rc), 0o755)
	_ = os.Remove(rc) // may be a dangling symlink to the host's resolver
	return os.WriteFile(rc, []byte(b.String()), 0o644)
}

// hostsMark starts the /etc/hosts the engine writes into a workspace that has
// none; from then on the file is the workspace's, like any other.
const hostsMark = "# written by cairn: localhost (rewritten on every start)\n"

// writeHosts gives a workspace without an /etc/hosts (images exported from
// Docker carry none: Docker adds one when a container starts) localhost,
// network on or off, so programs reach their own servers at localhost. Only
// localhost: the file is part of the workspace's files, and a copy (which
// has its own hostname) must restore exactly the files of its save, so the
// workspace's own hostname is not listed (docs/compatibility.md). Through
// os.Root: the workspace may have made /etc or the file a link to somewhere
// on the host.
func writeHosts(spec Spec) error {
	root, err := os.OpenRoot(spec.RootDir)
	if err != nil {
		return err
	}
	defer root.Close()
	const name = "etc/hosts"
	data, err := root.ReadFile(name)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil // unreadable (a link out of the root, a directory): leave it alone
	}
	if err == nil && len(bytes.TrimSpace(data)) > 0 {
		// ours exactly, or the workspace's own (written, or ours with lines
		// added: never undo them)
		return nil
	}
	want := hostsMark + "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"
	if err := root.MkdirAll("etc", 0o755); err != nil {
		return err
	}
	_ = root.Remove(name) // replace, never write through, whatever is there
	return root.WriteFile(name, []byte(want), 0o644)
}

// writeBundle writes the OCI config for a workspace. Written fresh before every
// start and restore so limit changes and path moves (a copy) take effect.
func (r *Runsc) writeBundle(spec Spec) error {
	if spec.Network {
		if err := r.writeResolvConf(spec); err != nil {
			return err
		}
	}
	if err := writeHosts(spec); err != nil {
		return err
	}
	dir := bundleDir(spec)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	cfg := ociSpec(spec)
	// gVisor puts an in-memory tmpfs on /tmp unless told otherwise; files there
	// would miss quick saves and vanish if the engine restarts. Keep /tmp on the
	// workspace's disk instead, but only when it is a real directory: the bind
	// is made on the host, so it must never follow a link the workspace planted.
	tmpDir := filepath.Join(spec.RootDir, "tmp")
	if err := os.Mkdir(tmpDir, 0o1777); err == nil {
		_ = os.Chmod(tmpDir, 0o1777) // umask
	}
	mounts := cfg["mounts"].([]map[string]any)
	if fi, err := os.Lstat(tmpDir); err == nil && fi.IsDir() {
		mounts = append(mounts, map[string]any{
			"destination": "/tmp", "type": "bind", "source": tmpDir,
			"options": []string{"rbind", "rw", "nosuid", "nodev"},
		})
	}
	mounts = append(mounts, map[string]any{
		"destination": initInSandbox, "type": "bind", "source": initFile(spec),
		"options": []string{"bind", "ro"},
	})
	if spec.MountDir != "" {
		mounts = append(mounts, map[string]any{
			"destination": "/run/cairn", "type": "bind", "source": spec.MountDir,
			"options": []string{"rbind", "ro", "nosuid", "nodev"},
		})
	}
	if spec.Network && len(spec.Egress) > 0 {
		// names resolve only through the workspace's forwarder (egress.go); the
		// workspace's own resolv.conf stays as it is, under this one
		hostIP, _ := subnet(spec)
		rc := filepath.Join(dir, "resolv.conf")
		if err := os.WriteFile(rc, []byte("nameserver "+hostIP+"\noptions timeout:2 attempts:2\n"), 0o644); err != nil {
			return err
		}
		mounts = append(mounts, map[string]any{
			"destination": "/etc/resolv.conf", "type": "bind", "source": rc,
			"options": []string{"bind", "ro"},
		})
	}
	cfg["mounts"] = mounts
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "config.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "config.json"))
}

func ociSpec(spec Spec) map[string]any {
	namespaces := []map[string]any{{"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}}
	if spec.Network {
		namespaces = append(namespaces, map[string]any{"type": "network", "path": netnsPath(spec)})
	} else {
		namespaces = append(namespaces, map[string]any{"type": "network"})
	}
	resources := map[string]any{"pids": map[string]any{"limit": 4096}}
	initEnv := map[string]string{}
	if spec.Limits.MemoryMB > 0 {
		// The workspace's limit is enforced inside the sandbox by cairn-init. The
		// host limit is a backstop above it (the sandbox's own overhead, and room
		// for cairn-init to act): crossing it kills the whole sandbox.
		limit := spec.Limits.MemoryMB << 20
		initEnv["CAIRN_MEMORY_LIMIT"] = strconv.FormatInt(limit, 10)
		resources["memory"] = map[string]any{"limit": hostMemoryMax(limit)}
	}
	if spec.Limits.CPUs > 0 {
		const period = 100000
		resources["cpu"] = map[string]any{"quota": int64(spec.Limits.CPUs * period), "period": period}
	}
	caps, sysOpts := defaultCaps, []string{"nosuid", "noexec", "nodev", "ro"}
	var extraMounts []map[string]any
	if spec.Docker {
		// A Docker daemon inside needs every capability, a writable /sys and
		// the cgroup filesystems. Under gVisor these are the sandbox kernel's
		// own: they reach neither the host nor other workspaces.
		caps, sysOpts = allCaps, []string{"nosuid", "noexec", "nodev", "rw"}
		extraMounts = append(extraMounts, map[string]any{"destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup", "options": []string{"nosuid", "noexec", "nodev", "relatime", "rw"}})
	}
	mounts := []map[string]any{
		{"destination": "/proc", "type": "proc", "source": "proc"},
		{"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": []string{"nosuid", "strictatime", "mode=755", "size=65536k"}},
		{"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": []string{"nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"}},
		{"destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": []string{"nosuid", "noexec", "nodev", "mode=1777", "size=268435456"}},
		{"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": sysOpts},
	}
	mounts = append(mounts, extraMounts...)
	return map[string]any{
		"ociVersion": "1.0.2",
		"process": map[string]any{
			"terminal": false,
			"user":     map[string]any{"uid": 0, "gid": 0},
			"args":     []string{initInSandbox},
			"env":      sandboxEnv(spec, initEnv),
			"cwd":      "/",
			"capabilities": map[string]any{
				"bounding":  caps,
				"effective": caps,
				"permitted": caps,
			},
			"rlimits": []map[string]any{{"type": "RLIMIT_NOFILE", "hard": 65536, "soft": 65536}},
		},
		"root":     map[string]any{"path": spec.RootDir, "readonly": false},
		"hostname": spec.Hostname,
		"mounts":   mounts,
		"linux": map[string]any{
			"cgroupsPath": cgroupPath(spec),
			"namespaces":  namespaces,
			"resources":   resources,
		},
	}
}

// allCaps is every Linux capability, for a workspace running a Docker daemon
// (Spec.Docker): granted by gVisor's kernel inside the sandbox only.
var allCaps = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
	"CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE", "CAP_NET_BIND_SERVICE",
	"CAP_NET_BROADCAST", "CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER",
	"CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE", "CAP_SYS_PACCT",
	"CAP_SYS_ADMIN", "CAP_SYS_BOOT", "CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME",
	"CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE", "CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL",
	"CAP_SETFCAP", "CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG", "CAP_WAKE_ALARM",
	"CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ", "CAP_PERFMON", "CAP_BPF", "CAP_CHECKPOINT_RESTORE",
}

// defaultCaps is the capability set Docker gives containers: enough for package
// managers and build tools; everything else (and the host) stays out of reach
// behind gVisor anyway.
var defaultCaps = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER", "CAP_MKNOD", "CAP_NET_RAW",
	"CAP_SETGID", "CAP_SETUID", "CAP_SETFCAP", "CAP_SETPCAP", "CAP_NET_BIND_SERVICE",
	"CAP_SYS_CHROOT", "CAP_KILL", "CAP_AUDIT_WRITE",
}

// --- network ------------------------------------------------------------------
//
// A workspace with network on gets its own network namespace with a veth pair
// to the host and NAT to the internet. Each workspace has a /30 in
// 10.200.0.0/16, chosen from its ID, so the same workspace always gets the same
// addresses (a restore must see the network it was saved with). Cloud metadata
// and the host's own addresses are blocked.

func netnsName(spec Spec) string { return "cairn-" + shortHash(spec.ID, 10) }
func netnsPath(spec Spec) string { return "/var/run/netns/" + netnsName(spec) }

func shortHash(s string, n int) string {
	h := fnv.New64a()
	h.Write([]byte(s))
	return fmt.Sprintf("%016x", h.Sum64())[:n]
}

// subnet returns the /30 for a workspace: host side .1, workspace side .2.
func subnet(spec Spec) (hostIP, wsIP string) {
	h := fnv.New32a()
	h.Write([]byte(spec.ID))
	slot := h.Sum32()%16000 + 1 // 16000 slots of 4 addresses in 10.200.0.0/16
	base := slot * 4
	a, b := byte(base>>8), byte(base)
	return fmt.Sprintf("10.200.%d.%d", a, b+1), fmt.Sprintf("10.200.%d.%d", a, b+2)
}

func (r *Runsc) netUp(spec Spec) error {
	if !spec.Network {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ns, hostIf, wsIf := netnsName(spec), "ch"+shortHash(spec.ID, 10), "cw"+shortHash(spec.ID, 10)
	hostIP, wsIP := subnet(spec)
	sh := func(args ...string) error {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
		return nil
	}
	_ = sh("ip", "netns", "add", ns) // exists already: fine
	if sh("ip", "-n", ns, "link", "show", wsIf) != nil {
		_ = sh("ip", "link", "del", hostIf)
		if err := sh("ip", "link", "add", hostIf, "type", "veth", "peer", "name", wsIf); err != nil {
			return err
		}
		if err := sh("ip", "link", "set", wsIf, "netns", ns); err != nil {
			return err
		}
	}
	// runsc strips the namespace on every start: re-apply everything
	steps := [][]string{
		{"ip", "addr", "replace", hostIP + "/30", "dev", hostIf},
		{"ip", "link", "set", hostIf, "up"},
		{"ip", "-n", ns, "addr", "flush", "dev", wsIf},
		{"ip", "-n", ns, "addr", "add", wsIP + "/30", "dev", wsIf},
		{"ip", "-n", ns, "link", "set", wsIf, "up"},
		{"ip", "-n", ns, "link", "set", "lo", "up"},
		{"ip", "-n", ns, "route", "replace", "default", "via", hostIP},
		{"sysctl", "-qw", "net.ipv4.ip_forward=1"},
	}
	for _, s := range steps {
		if err := sh(s...); err != nil {
			return err
		}
	}
	return r.firewallLocked(spec)
}

// firewall applies the host's rules for a workspace with network on.
func (r *Runsc) firewall(spec Spec) error {
	if !spec.Network {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.firewallLocked(spec)
}

func (r *Runsc) firewallLocked(spec Spec) error {
	hostIf := "ch" + shortHash(spec.ID, 10)
	_, wsIP := subnet(spec)
	sh := func(args ...string) error {
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(out))
		}
		return nil
	}
	// What the workspace may reach. -I puts a rule first in its chain (ahead
	// of distribution defaults: Docker sets FORWARD to DROP). With an
	// allow-list, its outbound traffic goes through its own chain instead.
	outbound := "ACCEPT"
	var guard *egressGuard
	if len(spec.Egress) > 0 {
		var err error
		if guard, err = r.guardLocked(spec); err != nil {
			return err
		}
		if err := guard.buildChain(); err != nil {
			return err
		}
		outbound = guard.chain
	}
	if probeRule != nil {
		// probes of restored connections bypass NAT (probe_linux.go); once
		// per host, shared by every workspace
		add := append([]string{"iptables", "-t", "raw", "-A"}, probeRule[2:]...)
		check := append([]string{"iptables", "-t", "raw", "-C"}, probeRule[2:]...)
		if sh(check...) != nil {
			if err := sh(add...); err != nil {
				return err
			}
		}
	}
	accepts := [][]string{
		{"-t", "nat", "-A", "POSTROUTING", "-s", wsIP + "/32", "!", "-o", hostIf, "-j", "MASQUERADE"},
		{"-I", "FORWARD", "-i", hostIf, "-j", outbound},
		{"-I", "FORWARD", "-o", hostIf, "-j", "ACCEPT"},
	}
	for _, rule := range accepts {
		if sh(append([]string{"iptables"}, checkRule(rule)...)...) == nil {
			continue
		}
		if err := sh(append([]string{"iptables"}, rule...)...); err != nil {
			return err
		}
	}
	// What it may not, checked before the accepts: removed and put back at
	// position 1 every time, so they lead even where rules were left in
	// another order (engines before this fix inserted them below the accepts,
	// which let workspaces reach cloud metadata).
	for _, rule := range blockRules(hostIf) {
		for sh(append([]string{"iptables", "-D"}, rule...)...) == nil {
		}
		if err := sh(append([]string{"iptables", "-I", rule[0], "1"}, rule[1:]...)...); err != nil {
			return err
		}
	}
	if spec.Proxy != nil {
		// the proxy is the only way out on the web ports (its own traffic
		// leaves from the host, not through FORWARD): first in their chains,
		// with the host DROP just put back
		for _, rule := range proxyRules(spec) {
			for sh(append([]string{"iptables", "-D"}, rule...)...) == nil {
			}
			if err := sh(append([]string{"iptables", "-I", rule[0], "1"}, rule[1:]...)...); err != nil {
				return err
			}
		}
		for _, rule := range redirectRules(spec) {
			for sh(append([]string{"iptables", "-t", "nat", "-D"}, rule...)...) == nil {
			}
			if err := sh(append([]string{"iptables", "-t", "nat", "-I", rule[0], "1"}, rule[1:]...)...); err != nil {
				return err
			}
		}
		if err := r.serveProxyLocked(spec); err != nil {
			return err
		}
	}
	if guard != nil {
		// its DNS forwarder is the one thing on the host it may reach: above the
		// host DROP just put back first
		for _, rule := range dnsRules(spec) {
			for sh(append([]string{"iptables", "-D"}, rule...)...) == nil {
			}
			if err := sh(append([]string{"iptables", "-I", rule[0], "1"}, rule[1:]...)...); err != nil {
				return err
			}
		}
		return guard.start()
	}
	return nil
}

// dnsRules let a workspace with an allow-list reach its DNS forwarder.
func dnsRules(spec Spec) [][]string {
	hostIf := "ch" + shortHash(spec.ID, 10)
	hostIP, _ := subnet(spec)
	return [][]string{
		{"INPUT", "-i", hostIf, "-d", hostIP, "-p", "udp", "--dport", "53", "-j", "ACCEPT"},
	}
}

// guardLocked returns the workspace's allow-list guard, made on first use.
func (r *Runsc) guardLocked(spec Spec) (*egressGuard, error) {
	if g := r.guards[spec.ID]; g != nil {
		g.refused.Store(&spec.EgressRefused)
		return g, nil
	}
	eg, err := ParseEgress(spec.Egress)
	if err != nil {
		return nil, err
	}
	hostIP, _ := subnet(spec)
	up := r.Upstream
	if len(up) == 0 {
		up = hostResolvers()
	}
	log := r.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	g := &egressGuard{eg: eg, chain: egressChain(spec), listen: hostIP + ":53", upstream: up, log: log.With("workspace", spec.ID), learned: map[netip.Addr]time.Time{}}
	g.refused.Store(&spec.EgressRefused)
	if r.guards == nil {
		r.guards = map[string]*egressGuard{}
	}
	r.guards[spec.ID] = g
	return g, nil
}

// blockRules keep a workspace away from cloud metadata services (credentials
// for the host's cloud account live there) and from the host itself.
func blockRules(hostIf string) [][]string {
	return [][]string{
		{"FORWARD", "-i", hostIf, "-d", "169.254.0.0/16", "-j", "DROP"},     // AWS, GCP, Azure, Oracle, DigitalOcean...
		{"FORWARD", "-i", hostIf, "-d", "100.100.100.200/32", "-j", "DROP"}, // Alibaba Cloud
		{"INPUT", "-i", hostIf, "-j", "DROP"},                               // the host is not reachable
	}
}

// checkRule turns an add (-A/-I CHAIN ...) into the matching check (-C CHAIN ...).
func checkRule(rule []string) []string {
	out := append([]string{}, rule...)
	for i, a := range out {
		if a == "-A" || a == "-I" {
			out[i] = "-C"
			break
		}
	}
	return out
}

func (r *Runsc) netDown(spec Spec) {
	if !spec.Network {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	hostIf := "ch" + shortHash(spec.ID, 10)
	_, wsIP := subnet(spec)
	rules := [][]string{
		{"-t", "nat", "-D", "POSTROUTING", "-s", wsIP + "/32", "!", "-o", hostIf, "-j", "MASQUERADE"},
		{"-D", "FORWARD", "-i", hostIf, "-j", "ACCEPT"},
		{"-D", "FORWARD", "-o", hostIf, "-j", "ACCEPT"},
	}
	for _, b := range blockRules(hostIf) {
		rules = append(rules, append([]string{"-D"}, b...))
	}
	for _, d := range proxyRules(spec) {
		rules = append(rules, append([]string{"-D"}, d...))
	}
	for _, d := range redirectRules(spec) {
		rules = append(rules, append([]string{"-t", "nat", "-D"}, d...))
	}
	if p := r.proxies[spec.ID]; p != nil {
		p.close()
		delete(r.proxies, spec.ID)
	}
	if g := r.guards[spec.ID]; g != nil || len(spec.Egress) > 0 {
		chain := egressChain(spec)
		rules = append(rules, []string{"-D", "FORWARD", "-i", hostIf, "-j", chain})
		for _, d := range dnsRules(spec) {
			rules = append(rules, append([]string{"-D"}, d...))
		}
		if g != nil {
			g.stop()
			delete(r.guards, spec.ID)
		}
		defer func() {
			_ = exec.Command("iptables", "-w", "-F", chain).Run()
			_ = exec.Command("iptables", "-w", "-X", chain).Run()
		}()
	}
	for _, rule := range rules {
		for exec.Command("iptables", rule...).Run() == nil { // every copy
		}
	}
	_ = exec.Command("ip", "link", "del", hostIf).Run()
	_ = exec.Command("ip", "netns", "del", netnsName(spec)).Run()
}
