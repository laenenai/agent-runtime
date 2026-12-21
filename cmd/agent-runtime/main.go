// Command agent-runtime runs the server components of the agent runtime.
package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/laenenai/agent-runtime/internal/components/restateexporter"
	"github.com/laenenai/agent-runtime/internal/components/restateingressguard"
	"github.com/laenenai/agent-runtime/internal/components/restatequeryproxy"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		os.Exit(1)
	}
}

func run() error {
	root, err := newRootCmd(components())
	if err != nil {
		_, _ = io.WriteString(os.Stderr, err.Error()+"\n")
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return root.ExecuteContext(ctx)
}

// components is every serve component. The restate-query-proxy, the
// restate-exporter and the restate-ingress-guard are Standalone: serve all
// never selects them, and each runs as its own process (agent-runtime serve
// <name>) with its own settings.
func components() []serve.Component {
	return []serve.Component{
		restatequeryproxy.New(),
		restateexporter.New(),
		restateingressguard.New(),
	}
}

func newRootCmd(comps []serve.Component) (*cobra.Command, error) {
	root := &cobra.Command{
		Use:          "agent-runtime",
		Short:        "Run the agent runtime server components",
		SilenceUsage: true,
	}
	serveCmd, err := newServeCmd(comps)
	if err != nil {
		return nil, err
	}
	root.AddCommand(serveCmd)
	root.AddCommand(newVersionCmd())
	return root, nil
}

func newServeCmd(comps []serve.Component) (*cobra.Command, error) {
	all := make([]settings.Setting, 0)
	for _, c := range comps {
		if c != nil {
			all = append(all, c.Settings()...)
		}
	}
	cmd := &cobra.Command{
		Use:   "serve <all|component...>",
		Short: "Run one or more server components in one process",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			selected, err := serve.Select(comps, args)
			if err != nil {
				_ = cmd.Usage()
				return err
			}
			if err := serve.Configure(selected, cmd.Flags()); err != nil {
				return err
			}
			return serve.Run(cmd.Context(), selected)
		},
	}
	if err := settings.Bind(cmd.Flags(), all); err != nil {
		return nil, err
	}
	cmd.SetUsageFunc(func(c *cobra.Command) error {
		use := "Usage:\n  " + c.UseLine() + "\n\n"
		_, err := io.WriteString(c.OutOrStderr(), use+settings.Usage(c.Flags(), all))
		return err
	})
	return cmd, nil
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			v := version
			if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
				v = info.Main.Version
			}
			_, err := io.WriteString(cmd.OutOrStdout(), v+"\n")
			return err
		},
	}
}
