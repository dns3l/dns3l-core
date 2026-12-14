package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	appctx "github.com/dns3l/dns3l-core/context"
	apiv1 "github.com/dns3l/dns3l-go/api"
	dns3l "github.com/dns3l/dns3l-go/client"
	"github.com/dns3l/dns3l-go/client/pagination"
	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

type CommandFactory struct {
	Out    io.Writer
	ErrOut io.Writer
	Client func(*RuntimeConfig) *Client

	opts FlagOptions
}

func NewRootCommand(out, errOut io.Writer) *cobra.Command {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	f := &CommandFactory{
		Out:    out,
		ErrOut: errOut,
		Client: NewClient,
		opts: FlagOptions{
			ConfigPath:         DefaultConfigPath,
			OIDCDaemonClientID: DefaultDaemonOIDCClient,
			Timeout:            DefaultTimeout,
			TimeoutClaim:       DefaultClaimTimeout,
		},
	}
	return f.newRootCommand()
}

func Execute() error {
	cmd := NewRootCommand(os.Stdout, os.Stderr)
	return cmd.Execute()
}

func (f *CommandFactory) newRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:           "dns3lcli",
		Short:         "Command-line client for dns3ld",
		Long:          rootLongHelp(),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			level := log.WarnLevel
			if f.opts.Debug {
				level = log.DebugLevel
			}
			if f.opts.Trace {
				level = log.TraceLevel
			}
			log.SetOutput(f.ErrOut)
			log.SetLevel(level)
		},
	}
	root.SetOut(f.Out)
	root.SetErr(f.ErrOut)
	root.PersistentFlags().StringVarP(&f.opts.ConfigPath, "config", "c", DefaultConfigPath, "YAML config path (env: DNS3L_CONFIG)")
	root.PersistentFlags().StringVar(&f.opts.Server, "server", "", "DNS3L API URL, for example https://example.com/api/v1 (config: server (aliases: instance, dns3l_instance); env: DNS3L_SERVER (alias: DNS3L_INSTANCE))")
	root.PersistentFlags().StringVar(&f.opts.ADUser, "ad-user", "", "AD user for OIDC password grant (config: ad_user; env: DNS3L_AD_USER)")
	root.PersistentFlags().StringVar(&f.opts.ADPassword, "ad-password", "", "AD password for OIDC password grant (config: ad_password (alias: ad_pass); env: DNS3L_AD_PASSWORD (alias: DNS3L_AD_PASS))")
	root.PersistentFlags().StringVar(&f.opts.OIDCClientID, "oidc-client-id", "", "OIDC client ID used to fetch tokens (config: oidc_client_id (alias: client_id); env: DNS3L_OIDC_CLIENT_ID (aliases: OIDC_CLIENT_ID, CLIENT_ID))")
	root.PersistentFlags().StringVar(&f.opts.OIDCClientSecret, "oidc-client-secret", "", "OIDC client secret used to fetch tokens (config: oidc_client_secret (alias: client_secret); env: DNS3L_OIDC_CLIENT_SECRET (aliases: OIDC_CLIENT_SECRET, CLIENT_SECRET))")
	root.PersistentFlags().StringVar(&f.opts.OIDCDaemonClientID, "oidc-daemon-client-id", DefaultDaemonOIDCClient, "OIDC audience daemon client ID (config: oidc_daemon_client_id; env: DNS3L_OIDC_DAEMON_CLIENT_ID (alias: DAEMON_CLIENT_ID))")
	root.PersistentFlags().StringVar(&f.opts.Token, "token", "", "manually fetched OIDC ID token (config: token; env: DNS3L_ID_TOKEN (alias: DNS3L_TOKEN))")
	root.PersistentFlags().StringVar(&f.opts.APIKey, "api-key", "", "DNS3L static API key (config: api_key; env: DNS3L_API_KEY)")
	root.PersistentFlags().BoolVar(&f.opts.NoAuth, "no-auth", false, "do not send authentication")
	root.PersistentFlags().BoolVar(&f.opts.JSON, "json", false, "print raw JSON responses")
	root.PersistentFlags().BoolVar(&f.opts.Debug, "debug", false, "write debug logs to stderr")
	root.PersistentFlags().BoolVar(&f.opts.Trace, "trace", false, "write trace logs to stderr")
	root.PersistentFlags().DurationVar(&f.opts.Timeout, "timeout", DefaultTimeout, "HTTP timeout (config: timeout; env: DNS3L_TIMEOUT)")
	root.PersistentFlags().DurationVar(&f.opts.TimeoutClaim, "timeout-claim", DefaultClaimTimeout, "HTTP timeout for certificate claims (config: timeout_claim; env: DNS3L_TIMEOUT_CLAIM)")
	root.PersistentFlags().Uint64Var(&f.opts.HiddenPaging, "hidden-paging", 0, "max elements to fetch with one request, 0 = disabled (config: hidden_paging; env: DNS3L_HIDDEN_PAGING)")

	root.AddCommand(f.newInfoCommand())
	root.AddCommand(f.newDNSCommand())
	root.AddCommand(f.newCACommand())
	root.AddCommand(f.newCRTCommand())
	root.AddCommand(f.newVersionCommand())
	return root
}

func rootLongHelp() string {
	return `Command-line client for dns3ld, version ` + appctx.ServiceVersion + ` (implemented API version ` + ImplementedAPIVersion + `)

Configuration:
  dns3lcli reads ./config.yaml by default. Override the path with --config or DNS3L_CONFIG.
  Values are resolved in this order: command-line flags, environment variables, config file.
  Config keys and environment variables are shown inline with the corresponding flags below.

Example config.yaml:
  server: https://my-server.com/api/v1
  ad_user: alice@example.com
  ad_password: change-me
  oidc_client_id: dns3l-api
  oidc_client_secret: change-me
  oidc_daemon_client_id: dns3ld
  token: eyJ...
  api_key: ...
  timeout: 60s
  timeout_claim: 10m

Required for OIDC-authenticated calls unless --token, --api-key, --no-auth, or anonymous access is used:
  server (aliases: instance, dns3l_instance), ad_user, ad_password (alias: ad_pass),
  oidc_client_id (alias: client_id), oidc_client_secret (alias: client_secret)`
}

func (f *CommandFactory) newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print dns3lcli and implemented API versions",
		RunE: func(cmd *cobra.Command, args []string) error {
			_, err := fmt.Fprintf(f.Out, "dns3lcli version: %s\nAPI version: %s\n", appctx.ServiceVersion, ImplementedAPIVersion)
			return err
		},
	}
}

func (f *CommandFactory) newInfoCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "info",
		Short: "Show server information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return f.runGetCommand(cmd,
				func(ctx context.Context, raw dns3l.ClientRaw) (io.ReadCloser, error) {
					return raw.GetServerInfo(ctx)
				},
				func(ctx context.Context, api dns3l.Client) error {
					info, err := api.GetServerInfo(ctx)
					if err != nil {
						return err
					}
					return PrintInfo(f.Out, derefOrZero(info), SupportsColor(os.Stdout))
				})
		},
	}
}

func (f *CommandFactory) newDNSCommand() *cobra.Command {
	dnsCmd := &cobra.Command{
		Use:   "dns",
		Short: "Show DNS provider information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return f.runGetCommand(cmd,
				func(ctx context.Context, raw dns3l.ClientRaw) (io.ReadCloser, error) {
					return raw.GetDNSHandlers(ctx)
				},
				func(ctx context.Context, api dns3l.Client) error {
					handlers, err := api.GetDNSHandlers(ctx)
					if err != nil {
						return err
					}
					return PrintDNSHandlers(f.Out, handlers, SupportsColor(os.Stdout))
				})
		},
	}
	dnsCmd.AddCommand(&cobra.Command{
		Use:   "rootzones",
		Short: "Show DNS root zones",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return f.runGetCommand(cmd,
				func(ctx context.Context, raw dns3l.ClientRaw) (io.ReadCloser, error) {
					return raw.GetDNSRootzones(ctx)
				},
				func(ctx context.Context, api dns3l.Client) error {
					rootzones, err := api.GetDNSRootzones(ctx)
					if err != nil {
						return err
					}
					return PrintDNSRootzones(f.Out, rootzones, SupportsColor(os.Stdout))
				})
		},
	})
	return dnsCmd
}

func (f *CommandFactory) newCACommand() *cobra.Command {
	caCmd := &cobra.Command{
		Use:   "ca",
		Short: "Show certificate authority information",
	}
	caCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List CAs",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return f.runGetCommand(cmd,
				func(ctx context.Context, raw dns3l.ClientRaw) (io.ReadCloser, error) {
					return raw.GetCAs(ctx)
				},
				func(ctx context.Context, api dns3l.Client) error {
					cas, err := api.GetCAs(ctx)
					if err != nil {
						return err
					}
					return PrintCAs(f.Out, cas, SupportsColor(os.Stdout))
				})
		},
	})
	caCmd.AddCommand(&cobra.Command{
		Use:   "get <ca-id>",
		Short: "Show one CA",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return f.runGetCommand(cmd,
				func(ctx context.Context, raw dns3l.ClientRaw) (io.ReadCloser, error) {
					return raw.GetCA(ctx, args[0])
				},
				func(ctx context.Context, api dns3l.Client) error {
					ca, err := api.GetCA(ctx, args[0])
					if err != nil {
						return err
					}
					return PrintCA(f.Out, derefOrZero(ca), SupportsColor(os.Stdout))
				})
		},
	})
	return caCmd
}

func (f *CommandFactory) newCRTCommand() *cobra.Command {
	crtCmd := &cobra.Command{
		Use:     "crt",
		Aliases: []string{"cert"},
		Short:   "Manage certificates",
	}
	crtCmd.AddCommand(f.newCRTListCommand())
	crtCmd.AddCommand(f.newCRTGetCommand())
	crtCmd.AddCommand(f.newCRTClaimCommand())
	crtCmd.AddCommand(f.newCRTDeleteCommand())
	crtCmd.AddCommand(f.newCRTPemCommand())
	return crtCmd
}

func (f *CommandFactory) newCRTListCommand() *cobra.Command {
	var caID string
	opts := dns3l.CertQueryOptions{}
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List certificates",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := f.runtimeConfig(cmd, false)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			api, err := f.Client(cfg).API(ctx)
			if err != nil {
				return err
			}
			api.SetHiddenPaging(cfg.HiddenPaging)
			if cfg.JSON && cfg.HiddenPaging == 0 {
				var body io.ReadCloser
				if caID != "" {
					body, _, err = api.Raw().GetCertsByCA(ctx, caID, &opts)
				} else {
					body, _, err = api.Raw().GetCerts(ctx, &opts)
				}
				if err != nil {
					return err
				}
				return StreamJSON(f.Out, body)
			}

			var certs []*apiv1.CertInfoWithCA
			var pinfo *pagination.Info
			if caID != "" {
				var caCerts []*apiv1.CertInfo
				caCerts, pinfo, err = api.GetCertsByCA(ctx, caID, &opts)
				if err != nil {
					return err
				}
				if cfg.JSON {
					return WriteJSONList(f.Out, caCerts)
				}
				certs = withEmptyCA(caCerts)
			} else {
				certs, pinfo, err = api.GetCerts(ctx, &opts)
				if err != nil {
					return err
				}
				if cfg.JSON {
					return WriteJSONList(f.Out, certs)
				}
			}
			footer := ""
			if pinfo != nil {
				footer = pinfo.String()
			}
			return PrintCerts(f.Out, footer, certs, SupportsColor(os.Stdout), caID != "")
		},
	}
	cmd.Flags().StringVar(&caID, "ca", "", "limit to a CA ID")
	cmd.Flags().Uint64Var(&opts.Limit, "limit", 0, "maximum number of entries to list (0 means infinite)")
	cmd.Flags().Uint64Var(&opts.Offset, "offset", 0, "number of matching items to skip")
	cmd.Flags().StringVar(&opts.Search, "search", "", "search for certificates")
	cmd.Flags().StringVar(&opts.Suffix, "suffix", "", "filter certificates by suffix")
	return cmd
}

func withEmptyCA(certs []*apiv1.CertInfo) []*apiv1.CertInfoWithCA {
	result := make([]*apiv1.CertInfoWithCA, 0, len(certs))
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		result = append(result, &apiv1.CertInfoWithCA{CertInfo: *cert})
	}
	return result
}

func (f *CommandFactory) newCRTGetCommand() *cobra.Command {
	var caID string
	cmd := &cobra.Command{
		Use:   "get <crt-name>",
		Short: "Show certificate metadata",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return f.runCRTGetCommand(cmd, caID, args[0])
		},
	}
	cmd.Flags().StringVar(&caID, "ca", "", "CA ID")
	return cmd
}

func (f *CommandFactory) runCRTGetCommand(cmd *cobra.Command, caID, certName string) error {
	cfg, err := f.runtimeConfig(cmd, false)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	api, err := f.Client(cfg).API(ctx)
	if err != nil {
		return err
	}
	if caID != "" {
		if cfg.JSON {
			body, err := api.Raw().GetCert(ctx, caID, certName)
			if err != nil {
				return err
			}
			return StreamJSON(f.Out, body)
		}
		cert, err := api.GetCert(ctx, caID, certName)
		if err != nil {
			return err
		}
		return PrintCert(f.Out, apiv1.CertInfoWithCA{CertInfo: derefOrZero(cert)}, SupportsColor(os.Stdout), true)
	}
	if cfg.JSON {
		body, err := api.Raw().GetCertAllCAs(ctx, certName)
		if err != nil {
			return err
		}
		single, err := singleCertJSONFromList(body, certName)
		if err != nil {
			return err
		}
		return WriteJSON(f.Out, single)
	}
	certs, err := api.GetCertAllCAs(ctx, certName)
	if err != nil {
		return err
	}
	if err := requireSingleCert(certName, len(certs)); err != nil {
		return err
	}
	return PrintCert(f.Out, derefOrZero(certs[0]), SupportsColor(os.Stdout), false)
}

// singleCertJSONFromList extracts the only element of a JSON array without
// re-encoding it.
func singleCertJSONFromList(body io.ReadCloser, certName string) ([]byte, error) {
	defer func() {
		_ = body.Close()
	}()
	var certs []json.RawMessage
	if err := json.NewDecoder(body).Decode(&certs); err != nil {
		return nil, fmt.Errorf("decode API response: %w", err)
	}
	if err := requireSingleCert(certName, len(certs)); err != nil {
		return nil, err
	}
	return certs[0], nil
}

func requireSingleCert(certName string, count int) error {
	switch count {
	case 0:
		return fmt.Errorf("certificate %q not found", certName)
	case 1:
		return nil
	default:
		return fmt.Errorf("multiple certificate entries found for %q; use --ca to disambiguate", certName)
	}
}

func (f *CommandFactory) newCRTClaimCommand() *cobra.Command {
	claim := apiv1.CertClaimInfo{}
	var san []string
	var autodnsIPv4 string
	cmd := &cobra.Command{
		Use:   "claim <ca-id> <name>",
		Short: "Claim a certificate from an ACME CA",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := f.runtimeConfig(cmd, true)
			if err != nil {
				return err
			}
			claim.Name = args[1]
			claim.SubjectAltNames = san
			if autodnsIPv4 != "" {
				claim.AutoDNS = &apiv1.AutoDNSInfo{IPv4: autodnsIPv4}
			}
			return f.runClaimCommand(cmd, cfg, args[0], &claim)
		},
	}
	cmd.Flags().BoolVar(&claim.Wildcard, "wildcard", false, "claim wildcard certificate")
	cmd.Flags().StringArrayVar(&san, "san", nil, "subject alternative name; repeatable")
	cmd.Flags().StringVar(&autodnsIPv4, "autodns-ipv4", "", "AutoDNS IPv4 address")
	cmd.Flags().Uint16Var(&claim.Hints.TTL, "ttl", 0, "certificate TTL hint in days")
	return cmd
}

func (f *CommandFactory) newCRTDeleteCommand() *cobra.Command {
	var caID string
	cmd := &cobra.Command{
		Use:   "delete <crt-name>",
		Short: "Delete a certificate",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := f.runtimeConfig(cmd, true)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			api, err := f.Client(cfg).API(ctx)
			if err != nil {
				return err
			}
			if caID != "" {
				err = api.DeleteCertByCA(ctx, caID, args[0])
			} else {
				err = api.DeleteCertAllCAs(ctx, args[0])
			}
			if err != nil {
				return err
			}
			return f.printEmptySuccess(cfg, "deleted")
		},
	}
	cmd.Flags().StringVar(&caID, "ca", "", "CA ID")
	return cmd
}

func (f *CommandFactory) newCRTPemCommand() *cobra.Command {
	var output string
	var outputDir string
	var noCheck bool
	var resource string
	cmd := &cobra.Command{
		Use:   "pem <ca-id> <crt-name>",
		Short: "Download PEM-encoded certificate resources",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := f.runtimeConfig(cmd, resource == "key")
			if err != nil {
				return err
			}
			if resource != "" {
				if !validPEMResource(resource) {
					return fmt.Errorf("unknown PEM resource %q", resource)
				}
				if outputDir != "" {
					return errors.New("--output-dir can only be used when downloading all PEM resources")
				}
				return f.runPEMSingle(cmd, cfg, args[0], args[1], dns3l.ResourceType(resource), output, !noCheck)
			}
			if output != "" {
				return errors.New("--output can only be used when downloading one PEM resource")
			}
			return f.runPEMAll(cmd, cfg, args[0], args[1], outputDir, !noCheck)
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write one PEM resource to this file")
	cmd.Flags().StringVar(&outputDir, "output-dir", "", "write all PEM resources to this directory")
	cmd.Flags().BoolVar(&noCheck, "no-pem-check", false, "disable PEM format validation")
	cmd.Flags().StringVarP(&resource, "resource", "r", "", "download a single PEM resource (crt|key|chain|root|rootchain|fullchain) instead of all")
	return cmd
}

// runGetCommand streams the raw JSON response if --json is set, otherwise
// runs print with the parsing API client.
func (f *CommandFactory) runGetCommand(cmd *cobra.Command,
	raw func(context.Context, dns3l.ClientRaw) (io.ReadCloser, error),
	print func(context.Context, dns3l.Client) error) error {
	cfg, err := f.runtimeConfig(cmd, false)
	if err != nil {
		return err
	}
	ctx := cmd.Context()
	api, err := f.Client(cfg).API(ctx)
	if err != nil {
		return err
	}
	if cfg.JSON {
		body, err := raw(ctx, api.Raw())
		if err != nil {
			return err
		}
		return StreamJSON(f.Out, body)
	}
	return print(ctx, api)
}

// printEmptySuccess handles API operations that return no response body.
func (f *CommandFactory) printEmptySuccess(cfg *RuntimeConfig, msg string) error {
	if cfg.JSON {
		return WriteJSON(f.Out, nil)
	}
	_, err := fmt.Fprintln(f.Out, msg)
	return err
}

func (f *CommandFactory) runClaimCommand(cmd *cobra.Command, cfg *RuntimeConfig, caID string, claim *apiv1.CertClaimInfo) error {
	cfg.Timeout = cfg.TimeoutClaim
	client := f.Client(cfg)
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(done)
		})
	}
	go progress(f.ErrOut, done)
	ctx := cmd.Context()
	api, err := client.API(ctx)
	if err == nil {
		err = api.ClaimCertificate(ctx, caID, claim)
	}
	stop()
	_, _ = fmt.Fprintln(f.ErrOut)
	if err != nil {
		return err
	}
	return f.printEmptySuccess(cfg, "certificate claim completed")
}

func (f *CommandFactory) runPEMSingle(cmd *cobra.Command, cfg *RuntimeConfig, caID, certName string,
	resource dns3l.ResourceType, output string, check bool) error {
	ctx := cmd.Context()
	api, err := f.Client(cfg).API(ctx)
	if err != nil {
		return err
	}
	body, err := api.Raw().GetResource(ctx, caID, certName, resource)
	if err != nil {
		return err
	}
	if !check {
		if output != "" {
			return StreamPEMFile(output, body)
		}
		return StreamPEM(f.Out, body)
	}
	// validation requires the complete resource before anything is written
	data, err := io.ReadAll(body)
	_ = body.Close()
	if err != nil {
		return fmt.Errorf("read API response: %w", err)
	}
	if err := ValidatePEM(data); err != nil {
		return err
	}
	if output != "" {
		return WritePEMFile(output, data, false)
	}
	return StreamPEM(f.Out, io.NopCloser(bytes.NewReader(data)))
}

func (f *CommandFactory) runPEMAll(cmd *cobra.Command, cfg *RuntimeConfig, caID, certName string, outputDir string, check bool) error {
	ctx := cmd.Context()
	api, err := f.Client(cfg).API(ctx)
	if err != nil {
		return err
	}
	if cfg.JSON {
		body, err := api.Raw().GetAllResources(ctx, caID, certName)
		if err != nil {
			return err
		}
		return StreamJSON(f.Out, body)
	}
	resources, err := api.GetAllResources(ctx, caID, certName)
	if err != nil {
		return err
	}
	if outputDir != "" {
		if err := WritePEMDirectory(outputDir, derefOrZero(resources), check); err != nil {
			return err
		}
		_, err := fmt.Fprintf(f.Out, "wrote PEM resources to %s\n", outputDir)
		return err
	}
	return PrintCertResources(f.Out, derefOrZero(resources), check, SupportsColor(os.Stdout))
}

func derefOrZero[T any](v *T) T {
	if v == nil {
		var zero T
		return zero
	}
	return *v
}

func (f *CommandFactory) runtimeConfig(cmd *cobra.Command, requireAuth bool) (*RuntimeConfig, error) {
	cfg, err := ResolveConfig(f.opts, changedFlags(cmd), requireAuth)
	if err != nil {
		return nil, err
	}
	if requireAuth || cfg.NoAuth {
		return cfg, nil
	}
	if cfg.hasDirectAuth() || cfg.hasCompleteOIDCAuth() {
		return cfg, nil
	}
	if cfg.hasPartialOIDCAuth() {
		return nil, fmt.Errorf("incomplete authentication setting(s): %s", strings.Join(missingAuthFields(cfg), ", "))
	}
	if !requireAuth {
		cfg.NoAuth = true
	}
	return cfg, nil
}

func changedFlags(cmd *cobra.Command) ChangedFlags {
	changed := ChangedFlags{}
	for c := cmd; c != nil; c = c.Parent() {
		c.Flags().VisitAll(func(flag *pflag.Flag) {
			if flag.Changed {
				changed[flag.Name] = true
			}
		})
		c.PersistentFlags().VisitAll(func(flag *pflag.Flag) {
			if flag.Changed {
				changed[flag.Name] = true
			}
		})
	}
	return changed
}

func progress(out io.Writer, done <-chan struct{}) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	_, _ = fmt.Fprint(out, "certificate claim in progress")
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			_, _ = fmt.Fprint(out, ".")
		}
	}
}

func validPEMResource(resource string) bool {
	for _, allowed := range []string{"crt", "key", "chain", "root", "rootchain", "fullchain"} {
		if resource == allowed {
			return true
		}
	}
	return false
}
