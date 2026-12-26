// Command apphost serves hosted applications from the app side of the trust
// boundary. R1 Task 1 provides settings, version reporting and health checks.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/server"
)

var version = "dev"

func main() {
	if err := runMain(); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "apphost: %v\n", err)
		os.Exit(1)
	}
}

func runMain() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return newRootCmd().ExecuteContext(ctx)
}

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "apphost",
		Short:         "host application skill registries",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.AddCommand(newVersionCmd(), newServeCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "print the build version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			cmd.Printf("%s\n", version)
		},
	}
}

func newServeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "serve hosted applications",
		Args:  cobra.NoArgs,
	}
	settings := config.Bind(cmd.Flags())
	devLab, devLabEnvErr := developmentLabDefault()
	cmd.Flags().BoolVar(&devLab, "dev-lab", devLab, "allow the R1 lab and development server")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		if devLabEnvErr != nil {
			return devLabEnvErr
		}
		if !devLab {
			return errors.New("apphost: R1 is lab and development only; explicitly pass --dev-lab")
		}
		if settings.Production {
			return errors.New("apphost: --production is unavailable until R3")
		}
		if err := settings.Validate(); err != nil {
			return err
		}
		return server.Run(cmd.Context(), settings, slog.Default())
	}
	return cmd
}

func developmentLabDefault() (bool, error) {
	raw, present := os.LookupEnv("APPHOST_DEV_LAB")
	if !present {
		return false, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, errors.New("apphost: APPHOST_DEV_LAB must be a boolean")
	}
	return value, nil
}
