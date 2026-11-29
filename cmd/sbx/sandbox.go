// Sandbox management operations

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	msb "github.com/superradcompany/microsandbox/sdk/go/core"

	agent "github.com/evsor/agent-sandbox/internal/agent/claude"
	"github.com/evsor/agent-sandbox/internal/config"
	"github.com/evsor/agent-sandbox/internal/policy"
	"github.com/evsor/agent-sandbox/internal/policy/claude"
)

const (
	nodeHome  = "/home/node"
	nodeOwner = policy.NodeUID + ":" + policy.NodeUID
	rootUser  = "root"
)

var (
	errNotRunning = errors.New("sandbox is not running")
	errNoSandbox  = errors.New("no sandbox recorded: run sbx init")
)

// spec is the sandbox spec from sandbox.toml in the user config dir.
type spec struct {
	dir string // the user config dir
	cfg *config.Config
	raw []byte
}

func loadSpec(dir string) (*spec, error) {
	cfg, raw, err := config.Load(filepath.Join(dir, config.SpecFile))
	if err != nil {
		return nil, err
	}

	return &spec{dir: dir, cfg: cfg, raw: raw}, nil
}

// path is the spec's file.
func (s *spec) path() string {
	return filepath.Join(s.dir, config.SpecFile)
}

// check runs the policy check on the spec.
func (s *spec) check() error {
	return policy.Check(policy.FromConfig(s.cfg, s.raw))
}

// imageTag is the spec's image tagged with a hash of the build context, so a changed build gets a new tag.
func (s *spec) imageTag() (string, error) {
	sum, err := config.BuildHash(os.DirFS(s.dir))
	if err != nil {
		return "", fmt.Errorf("hashing the build context in %s: %w", s.dir, err)
	}

	return s.cfg.Image + ":" + sum[:12], nil
}

// dirHash hashes what a create uses from the user config dir, which status compares with the last verified create.
func dirHash(dir string) (string, error) {
	sum, err := config.DirHash(os.DirFS(dir))
	if err != nil {
		return "", fmt.Errorf("hashing %s: %w", dir, err)
	}

	return sum, nil
}

// ensureImage builds the image from the user config dir with docker, checks it and loads it into msb, unless msb has it and rebuild is false.
func (a *app) ensureImage(ctx context.Context, s *spec, tag string, rebuild bool) error {
	if !rebuild {
		_, err := msb.Image.Get(ctx, tag)

		switch {
		case err == nil:
			a.report("ok", "image "+tag+" (msb has it)")

			return nil
		case !msb.IsKind(err, msb.ErrImageNotFound):
			return fmt.Errorf("finding image %s: %w", tag, err)
		}
	}

	build := a.command(ctx, "docker", "build", "-t", tag, s.dir)
	build.Stdout = os.Stderr

	if err := build.Run(); err != nil {
		return fmt.Errorf("docker build: %w", err)
	}

	if err := a.checkImage(ctx, tag); err != nil {
		return err
	}

	a.report("ok", "policy check: image "+tag)

	tmp, err := os.MkdirTemp("", "sbx-image-")
	if err != nil {
		return fmt.Errorf("creating a temporary directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	tar := filepath.Join(tmp, "image.tar")
	if err := a.command(ctx, "docker", "save", "-o", tar, tag).Run(); err != nil {
		return fmt.Errorf("docker save: %w", err)
	}

	if _, err := msb.Image.Load(ctx, tar, tag); err != nil {
		return fmt.Errorf("loading the image into msb: %w", err)
	}

	a.report("made", "image "+tag)

	return nil
}

// checkImage runs the policy check on a built image.
func (a *app) checkImage(ctx context.Context, tag string) error {
	out, err := a.command(ctx, "docker", "create", tag).Output()
	if err != nil {
		return fmt.Errorf("docker create: %w", err)
	}

	id := strings.TrimSpace(string(out))

	defer func() {
		if err := a.command(context.WithoutCancel(ctx), "docker", "rm", id).Run(); err != nil {
			slog.Warn("removing the check container", "container", id, "err", err)
		}
	}()

	tmp, err := os.MkdirTemp("", "sbx-check-")
	if err != nil {
		return fmt.Errorf("creating a temporary directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	// No trailing slash or -L on the source, so a link is copied as a link.
	dir := filepath.Join(tmp, "managed")
	if err := a.command(ctx, "docker", "cp", "-q", id+":"+claude.ManagedDir, dir).Run(); err != nil {
		return fmt.Errorf("docker cp %s: %w", claude.ManagedDir, err)
	}

	// os.DirFS follows a link at its root, which could point anywhere on the host.
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("reading the copied %s: %w", claude.ManagedDir, err)
	}

	if !info.IsDir() {
		return fmt.Errorf("image %s: %w: %s must be a real directory", tag, policy.ErrPolicy, claude.ManagedDir)
	}

	env, err := a.imageEnv(ctx, tag)
	if err != nil {
		return err
	}

	if err := errors.Join(policy.CheckManaged(os.DirFS(dir)), policy.CheckImageEnv(env)); err != nil {
		return fmt.Errorf("image %s: %w", tag, err)
	}

	return nil
}

// imageEnv returns the image's env as NAME=value entries.
func (a *app) imageEnv(ctx context.Context, tag string) ([]string, error) {
	out, err := a.command(ctx, "docker", "image", "inspect", "--format", "{{json .Config.Env}}", tag).Output()
	if err != nil {
		return nil, fmt.Errorf("docker image inspect: %w", err)
	}

	var env []string
	if err := json.Unmarshal(out, &env); err != nil {
		return nil, fmt.Errorf("parsing the image env: %w", err)
	}

	return env, nil
}

// createSandbox creates the detached sandbox, handing msb the secret values, which never enter the guest. replace recreates an existing
// one, keeping its volumes.
func (a *app) createSandbox(ctx context.Context, s *spec, image string, secrets map[string]string, replace bool) error {
	cfg := s.cfg

	env, err := cfg.EnvMap()
	if err != nil {
		return err
	}

	mounts := map[string]msb.MountConfig{}
	for _, v := range cfg.Volumes {
		mounts[v.Target] = msb.Mount.NamedWith(v.Name,
			msb.MountOptions{Nosuid: v.Nosuid, Nodev: v.Nodev},
			msb.NamedVolumeOptions{Mode: msb.NamedVolumeEnsureExists, Kind: msb.VolumeKind(v.Kind), SizeMiB: v.SizeMiB})
	}

	network := &msb.NetworkConfig{
		DefaultEgress:  msb.PolicyAction(cfg.Network.DefaultEgress),
		DefaultIngress: msb.PolicyAction(cfg.Network.DefaultIngress),
		DisableStrict:  !cfg.Network.Strict,
	}

	if cfg.Network.InterceptTLS {
		network.TLS = &msb.TLSConfig{}
	}

	for _, r := range cfg.Network.Rules() {
		network.Rules = append(network.Rules, msb.PolicyRule{
			Action: msb.PolicyAction(r.Action), Direction: msb.PolicyDirection(r.Direction),
			Destination: r.Destination, Protocol: msb.PolicyProtocol(r.Protocol), Port: r.Port,
		})
	}

	headers := true
	entries := make([]msb.SecretEntry, 0, len(cfg.Secrets))

	for _, sec := range cfg.Secrets {
		entries = append(entries, msb.Secret.Env(sec.Name, secrets[sec.Name], msb.SecretEnvOptions{
			Allow:               sec.Allow,
			AllowPlaceholderFor: sec.Passthrough,
			Placeholder:         sec.Placeholder,
			Substitution:        msb.SecretSubstitution{Headers: &headers, HeaderFields: sec.HeaderFields},
			ViolationAction:     msb.ViolationAction(sec.ViolationAction),
		}))
	}

	unlock, err := a.lock()
	if err != nil {
		return err
	}
	defer unlock()

	opts := []msb.SandboxOption{
		msb.WithImage(image),
		msb.WithPullPolicy(msb.PullPolicyNever), // the image is always loaded locally; never fetch a same-named one
		msb.WithCPUs(cfg.CPUs),
		msb.WithMemory(cfg.MemoryMiB),
		msb.WithRootDisk(msb.RootDisk.Managed(cfg.RootDiskMiB)),
		msb.WithUser(cfg.User),
		msb.WithWorkdir(cfg.Workdir),
		msb.WithShell(cfg.Shell),
		msb.WithSecurityProfile(msb.SecurityProfile(cfg.Security)),
		msb.WithEnv(env),
		msb.WithMounts(mounts),
		msb.WithNetwork(network),
		msb.WithSecrets(entries...),
		msb.WithDetached(),
	}

	if replace {
		// msb refuses to replace a running sandbox: its disk volumes still count as attached.
		if err := a.stopRunning(ctx); err != nil {
			return err
		}

		opts = append(opts, msb.WithReplace())
	}

	sb, err := msb.CreateSandbox(ctx, a.name, opts...)
	if err != nil {
		return fmt.Errorf("creating sandbox %s: %w", a.name, err)
	}

	release(ctx, sb)

	return nil
}

// handle finds the sandbox without starting it. Release it when done. msb.IsKind still recognizes the error it returns.
func (a *app) handle(ctx context.Context) (*msb.Sandbox, error) {
	if a.name == "" {
		return nil, errNoSandbox
	}

	sb, err := msb.GetSandbox(ctx, a.name)
	if err != nil {
		return nil, fmt.Errorf("finding sandbox %s: %w", a.name, err)
	}

	return sb, nil
}

// sandboxStatus reads the sandbox's current state.
func sandboxStatus(ctx context.Context, sb *msb.Sandbox) (msb.SandboxStatus, error) {
	st, err := sb.Status(ctx)
	if err != nil {
		return "", fmt.Errorf("reading the status of %s: %w", sb.Name(), err)
	}

	return st, nil
}

// stopRunning stops the sandbox if it exists and is running, and waits until it has stopped.
func (a *app) stopRunning(ctx context.Context) error {
	sb, err := a.handle(ctx)
	if msb.IsKind(err, msb.ErrSandboxNotFound) {
		return nil
	}

	if err != nil {
		return err
	}

	defer release(ctx, sb)

	st, err := sandboxStatus(ctx, sb)
	if err != nil || st != msb.SandboxStatusRunning {
		return err
	}

	if err := sb.Stop(ctx); err != nil {
		return fmt.Errorf("stopping %s: %w", a.name, err)
	}

	return nil
}

// startSandbox returns the sandbox, starting it detached only if it isn't running.
func (a *app) startSandbox(ctx context.Context) (*msb.Sandbox, error) {
	unlock, err := a.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()

	sb, err := a.handle(ctx)
	if err != nil {
		return nil, err
	}

	st, err := sandboxStatus(ctx, sb)
	if err != nil {
		release(ctx, sb)

		return nil, err
	}

	if st == msb.SandboxStatusRunning {
		return sb, nil
	}

	release(ctx, sb)

	// It fails on a running sandbox, so only now.
	sb, err = msb.StartSandboxDetached(ctx, a.name)
	if err != nil {
		return nil, fmt.Errorf("starting sandbox %s: %w", a.name, err)
	}

	return sb, nil
}

// runningSandbox returns the sandbox only if it is running: guest commands must never start it.
func (a *app) runningSandbox(ctx context.Context) (*msb.Sandbox, error) {
	sb, err := a.handle(ctx)
	if err != nil {
		return nil, err
	}

	st, err := sandboxStatus(ctx, sb)
	if err == nil && st != msb.SandboxStatusRunning {
		err = fmt.Errorf("%w: %s is %s", errNotRunning, a.name, st)
	}

	if err != nil {
		release(ctx, sb)

		return nil, err
	}

	return sb, nil
}

// release detaches from the sandbox, so it keeps running even if this handle started it, then frees the handle.
func release(ctx context.Context, sb *msb.Sandbox) {
	if err := sb.Detach(context.WithoutCancel(ctx)); err != nil {
		slog.Warn("detaching from the sandbox", "err", err)
	}

	if err := sb.Close(); err != nil {
		slog.Warn("closing the sandbox handle", "err", err)
	}
}

// guest runs one argv command in the sandbox, as node in its home or as root in /.
func guest(ctx context.Context, sb *msb.Sandbox, user, cmd string, args ...string) (*msb.ExecOutput, error) {
	cwd := nodeHome
	if user == rootUser {
		cwd = "/"
	}

	out, err := sb.Exec(ctx, cmd, args, msb.WithExecUser(user), msb.WithExecCwd(cwd))
	if err != nil {
		return nil, fmt.Errorf("running %s in the sandbox: %w", cmd, err)
	}

	return out, nil
}

// guestStdout runs one argv command in the sandbox and returns its output. The command must exit 0.
func guestStdout(ctx context.Context, sb *msb.Sandbox, user, cmd string, args ...string) (string, error) {
	out, err := guest(ctx, sb, user, cmd, args...)
	if err != nil {
		return "", err
	}

	if !out.Success() {
		return "", fmt.Errorf("%s exited %d: %q", cmd, out.ExitCode(), strings.TrimSpace(out.Stderr()))
	}

	return out.Stdout(), nil
}

// ownMounts starts the sandbox if needed and gives node the spec's mount roots.
func (a *app) ownMounts(ctx context.Context, s *spec) ([]string, error) {
	sb, err := a.startSandbox(ctx)
	if err != nil {
		return nil, err
	}

	defer release(ctx, sb)

	targets := make([]string, 0, len(s.cfg.Volumes))
	for _, v := range s.cfg.Volumes {
		targets = append(targets, v.Target)
	}

	return chownMounts(ctx, sb, targets)
}

// chownMounts gives node the mount roots.
func chownMounts(ctx context.Context, sb *msb.Sandbox, targets []string) ([]string, error) {
	var changed []string

	for _, target := range targets {
		owner, err := guestStdout(ctx, sb, rootUser, "stat", "-c", "%u:%g", target)
		if err != nil {
			return changed, err
		}

		if strings.TrimSpace(owner) == nodeOwner {
			continue
		}

		if _, err := guestStdout(ctx, sb, rootUser, "chown", nodeOwner, target); err != nil {
			return changed, err
		}

		changed = append(changed, target)
	}

	return changed, nil
}

// liveSpec reads the sandbox's live config.
func liveSpec(ctx context.Context, sb *msb.Sandbox) (policy.Spec, error) {
	raw, err := sb.ConfigJSON(ctx)
	if err != nil {
		return policy.Spec{}, fmt.Errorf("fetching the live config: %w", err)
	}

	return policy.FromConfigJSON([]byte(raw), func(name string) (string, error) {
		v, err := msb.GetVolume(ctx, name)
		if err != nil {
			return "", fmt.Errorf("finding the volume: %w", err)
		}

		return string(v.Kind()), nil
	})
}

// liveSecrets reads the secret declarations from the sandbox's live config, without their values.
func liveSecrets(ctx context.Context, sb *msb.Sandbox) ([]policy.Secret, error) {
	raw, err := sb.ConfigJSON(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetching the live config: %w", err)
	}

	live, err := policy.FromConfigJSON([]byte(raw), nil)
	if err != nil {
		return nil, err
	}

	return live.Secrets, nil
}

// backgroundSessions lists the background sessions, running claude as node in its home.
func backgroundSessions(ctx context.Context, sb *msb.Sandbox) ([]agent.Session, error) {
	out, err := guestStdout(ctx, sb, policy.NodeUser, agent.Command, agent.SessionsArgs...)
	if err != nil {
		return nil, err
	}

	return agent.ParseSessions([]byte(out))
}

// confirmSessions lists the background sessions an action stops and asks once if there are any or the caller has shown changes.
func (a *app) confirmSessions(ctx context.Context, action string, changed bool) error {
	var sessions []agent.Session

	sb, err := a.runningSandbox(ctx)

	switch {
	case errors.Is(err, errNotRunning) || msb.IsKind(err, msb.ErrSandboxNotFound):
		// nothing running, so no sessions to stop
	case err != nil:
		return err
	default:
		sessions, err = backgroundSessions(ctx, sb)

		release(ctx, sb)

		if err != nil {
			return err
		}
	}

	if len(sessions) == 0 && !changed {
		return nil
	}

	if len(sessions) > 0 {
		fmt.Fprintf(a.out, "%s stops %d background session(s):\n", action, len(sessions))
	}

	for _, s := range sessions {
		fmt.Fprintf(a.out, "  %q  %q  %q  %q\n", s.ID, s.State, s.Name, s.Cwd)
	}

	if !a.ask("Continue?") {
		return errors.New("cancelled")
	}

	return nil
}
