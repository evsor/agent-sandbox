// The status command: reports on the sandbox

package main

import (
	"context"
	"fmt"

	msb "github.com/superradcompany/microsandbox/sdk/go/core"

	"github.com/spf13/cobra"

	agent "github.com/evsor/agent-sandbox/internal/agent/claude"
	"github.com/evsor/agent-sandbox/internal/policy"
)

func newStatusCmd(a *app) *cobra.Command {
	return newCmd("status", "Show the sandbox's state, image, pending rebuild, volume usage, login and background sessions", a.status)
}

func (a *app) status(ctx context.Context) error {
	if a.name == "" {
		fmt.Fprintln(a.out, "sandbox  not created (run sbx init)")

		return nil
	}

	sb, err := a.handle(ctx)
	if msb.IsKind(err, msb.ErrSandboxNotFound) {
		fmt.Fprintf(a.out, "sandbox  %s: not created (run sbx init)\n", a.name)

		return nil
	}

	if err != nil {
		return err
	}

	defer release(ctx, sb)

	live, err := liveSpec(ctx, sb)
	if err != nil {
		return err
	}

	st, err := sandboxStatus(ctx, sb)
	if err != nil {
		return err
	}

	fmt.Fprintf(a.out, "sandbox  %s: %s\nimage    %s\n", a.name, st, live.Image)

	if err := a.pendingRebuild(); err != nil {
		return err
	}

	// An exec into a stopped sandbox would start it.
	if st != msb.SandboxStatusRunning {
		return nil
	}

	for _, mount := range live.Mounts {
		if err := a.volumeUsage(ctx, sb, mount); err != nil {
			return err
		}
	}

	if err := a.loginStatus(ctx, sb); err != nil {
		return err
	}

	sessions, err := backgroundSessions(ctx, sb)
	if err != nil {
		return err
	}

	fmt.Fprintf(a.out, "agents   %d background session(s)\n", len(sessions))

	for _, s := range sessions {
		fmt.Fprintf(a.out, "         %q  %q  %q  %q\n", s.ID, s.State, s.Name, s.Cwd)
	}

	return nil
}

// pendingRebuild compares the user config dir with the one of the last verified create.
func (a *app) pendingRebuild() error {
	st, err := a.loadState()
	if err != nil {
		return err
	}

	if st.ConfigHash == "" {
		fmt.Fprintln(a.out, "rebuild  never rebuilt")

		return nil
	}

	hash, err := dirHash(a.configDir)
	if err != nil {
		// A config dir that can't be read shouldn't hide the rest of the report.
		fmt.Fprintf(a.out, "rebuild  unknown: %v\n", err)

		return nil
	}

	if hash == st.ConfigHash {
		fmt.Fprintln(a.out, "rebuild  up to date")
	} else {
		fmt.Fprintln(a.out, "rebuild  pending (run sbx rebuild)")
	}

	return nil
}

// volumeUsage reads usage with df in the guest: the SDK reports 0 for disk volumes.
func (a *app) volumeUsage(ctx context.Context, sb *msb.Sandbox, mount policy.Mount) error {
	out, err := guestStdout(ctx, sb, policy.NodeUser, "df", policy.DFArgs(mount.Target)...)
	if err != nil {
		return fmt.Errorf("volume %s: %w", mount.Name, err)
	}

	used, size, err := policy.ParseDF(out)
	if err != nil {
		return fmt.Errorf("volume %s: %w", mount.Name, err)
	}

	pct := used * 100 / size

	warn := ""
	if pct >= 80 {
		warn = "  WARNING: 80% or more used (disk volumes can't grow)"
	}

	fmt.Fprintf(a.out, "volume   %s: %.1f of %.1f GiB (%d%%)%s\n", mount.Name, float64(used)/(1<<30), float64(size)/(1<<30), pct, warn)

	return nil
}

// loginStatus reads the login from stdout whatever the exit status: `claude auth status` exits 1 when not logged in.
func (a *app) loginStatus(ctx context.Context, sb *msb.Sandbox) error {
	out, err := guest(ctx, sb, policy.NodeUser, agent.Command, agent.AuthStatusArgs...)
	if err != nil {
		return err
	}

	login, err := agent.ParseLogin(out.StdoutBytes())
	if err != nil {
		return err
	}

	if login.LoggedIn {
		fmt.Fprintf(a.out, "login    logged in (%q)\n", login.Method)
	} else {
		fmt.Fprintln(a.out, "login    not logged in (run /login in the sandbox)")
	}

	return nil
}
