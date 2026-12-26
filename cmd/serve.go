/*
Copyright © 2026 Atom Pi <coder.atompi@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/sre-zone/acapa/internal/api"
	"github.com/sre-zone/acapa/internal/config"
	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/intel"
	"github.com/sre-zone/acapa/internal/server"
	"github.com/sre-zone/acapa/internal/store"
	"github.com/sre-zone/acapa/internal/webui"
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the pcap analysis platform",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runServe(cmd.Context(), v, cmd.Flags(), cfgFile)
	},
}

func init() {
	flags := serveCmd.Flags()
	flags.String("addr", "", "HTTP listen address (default 127.0.0.1:8080)")
	flags.String("data-dir", "", "data directory holding the database and uploads (default data)")
	flags.String("max-upload-size", "", "maximum size of one uploaded capture, e.g. 500MiB or 2GiB (default 2GiB)")
	rootCmd.AddCommand(serveCmd)
}

// bindServeFlags maps each serve flag onto its config key. A changed flag outranks environment and file values.
func bindServeFlags(v *viper.Viper, flags *pflag.FlagSet) error {
	for key, name := range map[string]string{
		"server.addr":     "addr",
		"data.dir":        "data-dir",
		"upload.max_size": "max-upload-size",
	} {
		if err := v.BindPFlag(key, flags.Lookup(name)); err != nil {
			return fmt.Errorf("bind --%s: %w", name, err)
		}
	}
	return nil
}

// runServe receives its context and flags as parameters instead of reading the serveCmd variable:
// serveCmd's initializer refers to this function, so referring back to serveCmd would be an initialization cycle.
func runServe(ctx context.Context, v *viper.Viper, flags *pflag.FlagSet, configFile string) error {
	if err := bindServeFlags(v, flags); err != nil {
		return err
	}
	cfg, err := config.Load(v, configFile)
	if err != nil {
		return err
	}
	for _, dir := range []string{cfg.Data.Dir, cfg.UploadsDir(), cfg.TmpDir(), cfg.LibDir()} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create directory %s: %w", dir, err)
		}
	}
	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	for _, state := range st.LoadIntelLibraries(cfg.LibDir()) {
		switch {
		case state.State == intel.LibraryReady:
			slog.InfoContext(ctx, "intel: library read", "library", state.Name, "files", state.Files, "dir", cfg.LibDir())
		case state.Name == intel.LibraryAllowlist || state.Name == intel.LibraryGeoIP:
			slog.InfoContext(ctx, "intel: optional library not in use", "library", state.Name)
		default:
			slog.WarnContext(ctx, "intel: library not available; the threat intel page says how to add it",
				"library", state.Name, "state", state.State, "err", state.Error, "dir", cfg.LibDir())
		}
	}
	svc := ingest.New(st, cfg.UploadsDir(), cfg.TmpDir(), cfg.Upload.MaxSize)
	if err := svc.Recover(ctx); err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		svc.Run(runCtx)
	}()
	err = server.New(buildHandler(st, svc)).Run(ctx, cfg.Server.Addr)
	cancel()
	wg.Wait()
	return err
}

// buildHandler assembles the root handler: the JSON API under /api/ and the embedded web UI everywhere else.
func buildHandler(st *store.Store, svc *ingest.Service) http.Handler {
	root := http.NewServeMux()
	root.Handle("/api/", api.New(st, svc).Routes())
	root.Handle("/", webui.Handler())
	return root
}
