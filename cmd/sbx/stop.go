// The stop command: stops the sandbox

package main

import (
	"context"
	"fmt"

	msb "github.com/superradcompany/microsandbox/sdk/go/core"

	"github.com/spf13/cobra"
)

func newStopCmd(a *app) *cobra.Command {
	return newCmd("stop", "Stops the sandbox", a.stop)
}

func (a *app) stop(ctx context.Context) error {
	sb, err := a.handle(ctx)
	if err != nil {
		return err
	}

	defer release(ctx, sb)

	st, err := sandboxStatus(ctx, sb)
	if err != nil {
		return err
	}

	if st == msb.SandboxStatusStopped {
		fmt.Fprintf(a.out, "%s is already stopped\n", a.name)

		return nil
	}

	if err := sb.Stop(ctx); err != nil {
		return fmt.Errorf("stopping %s: %w", a.name, err)
	}

	fmt.Fprintf(a.out, "%s stopped\n", a.name)

	return nil
}
