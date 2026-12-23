package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/buildinfo"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/prompt"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

const jsonSchemaVersion = 1

// SilentExitError tells main() to exit with ExitCode without printing duplicate error text
// (essential when --json has already emitted a structured JSON error envelope to stdout).
type SilentExitError struct {
	ExitCode int
	Err      error
}

func (e *SilentExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.ExitCode)
}

func (e *SilentExitError) Unwrap() error { return e.Err }

type jsonEnvelope struct {
	SchemaVersion int    `json:"schema_version"`
	OK            bool   `json:"ok"`
	Data          any    `json:"data,omitempty"`
	Error         string `json:"error,omitempty"`
}

type vaultInitResponse struct {
	VaultID            string   `json:"vault_id"`
	Username           string   `json:"username"`
	KeyEpoch           uint64   `json:"key_epoch"`
	CommitSeq          uint64   `json:"commit_seq"`
	TOTPSecret         string   `json:"totp_secret"`
	TOTPProvisionURL   string   `json:"totp_provision_url"`
	RecoveryCodes      []string `json:"recovery_codes"`
	OfflineRecoveryKey string   `json:"offline_recovery_key"`
}

func newVaultInitResponse(res *vault.InitResult) vaultInitResponse {
	return vaultInitResponse{
		VaultID:            res.Snapshot.Pointer.VaultID,
		Username:           res.Snapshot.State.Username,
		KeyEpoch:           res.Snapshot.State.KeyEpoch,
		CommitSeq:          res.Snapshot.Pointer.CommitSeq,
		TOTPSecret:         res.TOTPSecret,
		TOTPProvisionURL:   res.TOTPProvisionURL,
		RecoveryCodes:      res.RecoveryCodes,
		OfflineRecoveryKey: res.OfflineRecoveryKey,
	}
}

type vaultRecoverResponse struct {
	VaultID               string   `json:"vault_id"`
	Username              string   `json:"username"`
	KeyEpoch              uint64   `json:"key_epoch"`
	CommitSeq             uint64   `json:"commit_seq"`
	InvalidatedHWSlots    []string `json:"invalidated_hw_slots"`
	NewOfflineRecoveryKey string   `json:"new_offline_recovery_key,omitempty"`
	NewTOTPSecret         string   `json:"new_totp_secret,omitempty"`
	NewTOTPURL            string   `json:"new_totp_url,omitempty"`
	NewRecoveryCodes      []string `json:"new_recovery_codes,omitempty"`
}

type vaultStatusResponse struct {
	*app.Status
	AllowHardwareRecovery *bool `json:"allow_hardware_recovery,omitempty"`
}

type vaultSettingsResponse struct {
	AllowHardwareRecovery   bool   `json:"allow_hardware_recovery"`
	DisableHardwareRecovery bool   `json:"disable_hardware_recovery"`
	HighSecurityPerOp       bool   `json:"high_security_per_op"`
	AutoLockMinutes         int    `json:"auto_lock_minutes"`
	CloseToTray             bool   `json:"close_to_tray"`
	ClipboardClearSeconds   int    `json:"clipboard_clear_seconds"`
	ExpiryWarnDays          int    `json:"expiry_warn_days"`
	Language                string `json:"language"`
}

func newVaultSettingsResponse(cfg vault.VaultSettings) vaultSettingsResponse {
	return vaultSettingsResponse{
		AllowHardwareRecovery:   !cfg.DisableHardwareRecovery,
		DisableHardwareRecovery: cfg.DisableHardwareRecovery,
		HighSecurityPerOp:       cfg.HighSecurityPerOp,
		AutoLockMinutes:         cfg.AutoLockMinutes,
		CloseToTray:             cfg.CloseToTray,
		ClipboardClearSeconds:   cfg.ClipboardClearSeconds,
		ExpiryWarnDays:          cfg.ExpiryWarnDays,
		Language:                cfg.Language,
	}
}

func newVaultRecoverResponse(res *vault.OfflineRecoveryResult) vaultRecoverResponse {
	invSlots := res.InvalidatedHWSlots
	if invSlots == nil {
		invSlots = []string{}
	}
	return vaultRecoverResponse{
		VaultID:               res.Snapshot.Pointer.VaultID,
		Username:              res.Snapshot.State.Username,
		KeyEpoch:              res.Snapshot.State.KeyEpoch,
		CommitSeq:             res.Snapshot.Pointer.CommitSeq,
		InvalidatedHWSlots:    invSlots,
		NewOfflineRecoveryKey: res.NewRecoveryKey,
		NewTOTPSecret:         res.NewTOTPSecret,
		NewTOTPURL:            res.NewTOTPURL,
		NewRecoveryCodes:      res.NewRecoveryCodes,
	}
}

type rootContext struct {
	dataDir        string
	profile        string
	jsonOutput     bool
	nonInteractive bool
	out            io.Writer
	errOut         io.Writer
	hwRegistry     *hwunlock.Registry
}

func (rc *rootContext) resolveNonInteractive(cmd *cobra.Command) bool {
	if cmd != nil && (cmd.Flags().Changed("non-interactive") || cmd.Root().PersistentFlags().Changed("non-interactive")) {
		return rc.nonInteractive
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("MYGO_GPG_NON_INTERACTIVE"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func NewRootCmd(out, errOut io.Writer, hwRegistry *hwunlock.Registry) *cobra.Command {
	if out == nil {
		out = os.Stdout
	}
	if errOut == nil {
		errOut = os.Stderr
	}
	rc := &rootContext{
		out:        out,
		errOut:     errOut,
		hwRegistry: hwRegistry,
	}

	root := &cobra.Command{
		Use:           "mygo-gpg-cli",
		Short:         "Pure Go OpenPGP Vault, RPM & DEB/APT Signing CLI",
		Long:          "Pure Go OpenPGP Vault, RPM & DEB/APT Signing CLI.\n\nNon-interactive vault unlock environment variables:\n  MYGO_GPG_VAULT_PASSWORD_FILE  Path to a restricted (0600) file containing the vault master password\n  MYGO_GPG_VAULT_TOTP_FILE      Path to a restricted (0600) file containing the TOTP or recovery code\n  MYGO_GPG_NON_INTERACTIVE      Set to 1/true/yes to disable interactive prompts and hardware waits",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, _ []string) {
			if rc.resolveNonInteractive(cmd) {
				ctx := cmd.Context()
				if ctx == nil {
					ctx = context.Background()
				}
				ctx = prompt.WithNonInteractive(ctx)
				ctx = hwunlock.WithNonInteractive(ctx)
				cmd.SetContext(ctx)
			}
		},
	}
	root.SetOut(out)
	root.SetErr(errOut)
	root.PersistentFlags().StringVar(&rc.dataDir, "data-dir", "", "Override application data directory")
	root.PersistentFlags().StringVar(&rc.profile, "profile", "", "Select Vault profile by name or UUID")
	root.PersistentFlags().BoolVar(&rc.jsonOutput, "json", false, "Emit clean versioned JSON output on stdout")
	root.PersistentFlags().BoolVar(&rc.nonInteractive, "non-interactive", false, "Fail fast instead of prompting interactively or waiting on hardware unlock (overrides MYGO_GPG_NON_INTERACTIVE)")

	root.AddCommand(
		rc.newVersionCmd(),
		rc.newProfileCmd(),
		rc.newVaultCmd(),
		rc.newKeyCmd(),
		rc.newPGPCmd(),
		rc.newRPMCmd(),
		rc.newAPTCmd(),
		rc.newBackupCmd(),
		rc.newMigrateCmd(),
		rc.newAuditCmd(),
		rc.newCICmd(),
	)
	return root
}

// argsWantJSON scans CLI args before "--" for --json / --json=<bool> (last occurrence wins).
func argsWantJSON(args []string) bool {
	want := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--json" {
			want = true
			continue
		}
		if val, ok := strings.CutPrefix(a, "--json="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				want = parsed
			}
		}
	}
	return want
}

// Execute runs the CLI and translates errors cleanly for both --json and human modes.
func Execute(args []string, out, errOut io.Writer, hwRegistry *hwunlock.Registry) error {
	cmd := NewRootCmd(out, errOut, hwRegistry)
	cmd.SetArgs(args)
	err := cmd.Execute()
	if err == nil {
		return nil
	}
	var silent *SilentExitError
	if errors.As(err, &silent) {
		return silent
	}
	// Check if --json was requested so even flag/arg parse errors emit clean JSON on stdout.
	if argsWantJSON(args) {
		_ = writeJSON(out, jsonEnvelope{
			SchemaVersion: jsonSchemaVersion,
			OK:            false,
			Error:         err.Error(),
		})
		return &SilentExitError{ExitCode: 1, Err: err}
	}
	writef(errOut, "Error: %v\n", err)
	return &SilentExitError{ExitCode: 1, Err: err}
}

func writeLine(w io.Writer, s string) {
	_, _ = fmt.Fprintln(w, s)
}

func writef(w io.Writer, format string, args ...any) {
	_, _ = fmt.Fprintf(w, format, args...)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (rc *rootContext) emitOK(data any, humanFn func(w io.Writer)) error {
	if rc.jsonOutput {
		return writeJSON(rc.out, jsonEnvelope{
			SchemaVersion: jsonSchemaVersion,
			OK:            true,
			Data:          data,
		})
	}
	if humanFn != nil {
		humanFn(rc.out)
	}
	return nil
}

func (rc *rootContext) emitFail(data any, err error, humanFn func(w io.Writer)) error {
	if rc.jsonOutput {
		_ = writeJSON(rc.out, jsonEnvelope{
			SchemaVersion: jsonSchemaVersion,
			OK:            false,
			Data:          data,
			Error:         err.Error(),
		})
		return &SilentExitError{ExitCode: 1, Err: err}
	}
	if humanFn != nil {
		humanFn(rc.out)
	}
	return err
}

func (rc *rootContext) openService() (*app.Service, error) {
	svc, err := app.NewService(rc.dataDir, rc.hwRegistry)
	if err != nil {
		return nil, err
	}
	svc.SetIntentObserverWithChannel("cli_stderr", func(intent string) {
		if strings.TrimSpace(intent) != "" {
			writef(rc.errOut, "[High-Security Confirmation] %s\n", intent)
		}
	})
	if strings.TrimSpace(rc.profile) != "" {
		if err := svc.SelectProfile(rc.profile); err != nil {
			return nil, err
		}
	}
	return svc, nil
}

// unlockForCommand unlocks a vault for a single CLI invocation using interactive prompts
// (or optional restricted secret files via env MYGO_GPG_VAULT_PASSWORD_FILE / MYGO_GPG_VAULT_TOTP_FILE).
func (rc *rootContext) unlockForCommand(ctx context.Context, svc *app.Service) error {
	st, err := svc.Status()
	if err != nil {
		return err
	}
	if !st.Initialized {
		return vault.ErrVaultNotInitialized
	}
	if st.Unlocked {
		return nil
	}
	username := ""
	if st.Index != nil {
		username = st.Index.Username
	}
	pw, err := readVaultPasswordInteractive(ctx)
	if err != nil {
		return err
	}
	totpCode, err := readVaultTOTPInteractive(ctx)
	if err != nil {
		return err
	}
	_, err = svc.UnlockPassword(username, pw, totpCode)
	return err
}

func readVaultPasswordInteractive(ctx context.Context) (string, error) {
	if pwFile := strings.TrimSpace(os.Getenv("MYGO_GPG_VAULT_PASSWORD_FILE")); pwFile != "" {
		raw, err := app.ReadRestrictedSecretFile(pwFile, 4096)
		if err != nil {
			return "", err
		}
		defer crypto.ZeroBytes(raw)
		return strings.TrimRight(string(raw), "\r\n"), nil
	}
	return prompt.ReadSecretContext(ctx, "Vault master password")
}

func readVaultTOTPInteractive(ctx context.Context) (string, error) {
	if totpFile := strings.TrimSpace(os.Getenv("MYGO_GPG_VAULT_TOTP_FILE")); totpFile != "" {
		raw, err := app.ReadRestrictedSecretFile(totpFile, 4096)
		if err != nil {
			return "", err
		}
		defer crypto.ZeroBytes(raw)
		return strings.TrimRight(string(raw), "\r\n"), nil
	}
	return prompt.ReadSecretContext(ctx, "TOTP or recovery code")
}

// ---- version ----

func (rc *rootContext) newVersionCmd() *cobra.Command {
	var checkUpdate bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Show version and build information (optional manual update check)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			info := buildinfo.Current()
			payload := map[string]any{"build": info}
			var upd *buildinfo.ReleaseInfo
			if checkUpdate {
				var err error
				upd, err = buildinfo.CheckLatestRelease(cmd.Context(), buildinfo.Version, buildinfo.DefaultRepo)
				if err != nil {
					return rc.emitFail(payload, err, nil)
				}
				payload["update"] = upd
			}
			return rc.emitOK(payload, func(w io.Writer) {
				writef(w, "mygo-gpg %s (%s, %s, %s/%s)\n", info.Version, info.Commit, info.GoVersion, info.GOOS, info.GOARCH)
				if upd != nil {
					if upd.UpdateAvail {
						writef(w, "Update available: %s (%s)\n", upd.TagName, upd.HTMLURL)
					} else {
						writef(w, "Up to date (latest: %s)\n", upd.TagName)
					}
				}
			})
		},
	}
	cmd.Flags().BoolVar(&checkUpdate, "check-update", false, "Explicitly check GitHub Releases for updates")
	return cmd
}

// ---- profile ----

func (rc *rootContext) newProfileCmd() *cobra.Command {
	profileCmd := &cobra.Command{
		Use:   "profile",
		Short: "Manage multiple Vault profiles",
	}

	profileCmd.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List all Vault profiles",
		RunE: func(_ *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			idx, err := svc.ListProfiles()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(idx, func(w io.Writer) {
				if len(idx.Profiles) == 0 {
					writeLine(w, "No vault profiles created yet.")
					return
				}
				for _, p := range idx.Profiles {
					mark := " "
					if p.ID == idx.DefaultVaultID {
						mark = "*"
					}
					writef(w, "%s %-20s  %s  (%s/%s)\n", mark, pgp.SanitizeUIDDisplay(p.Name), p.ID, pgp.SanitizeUIDDisplay(p.Icon), pgp.SanitizeUIDDisplay(p.Color))
				}
			})
		},
	})

	{
		var icon, color string
		var makeDefault bool
		createCmd := &cobra.Command{
			Use:   "create <name>",
			Short: "Create a new Vault profile",
			Args:  cobra.ExactArgs(1),
			RunE: func(_ *cobra.Command, args []string) error {
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				prof, err := svc.CreateProfile(args[0], icon, color, makeDefault)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(prof, func(w io.Writer) {
					writef(w, "Created profile %q (%s)\n", prof.Name, prof.ID)
				})
			},
		}
		createCmd.Flags().StringVar(&icon, "icon", "shield", "Profile icon hint")
		createCmd.Flags().StringVar(&color, "color", "blue", "Profile color hint")
		createCmd.Flags().BoolVar(&makeDefault, "default", false, "Set as default profile")
		profileCmd.AddCommand(createCmd)
	}

	{
		var icon, color string
		renameCmd := &cobra.Command{
			Use:   "rename <id-or-name> <new-name>",
			Short: "Rename a Vault profile (UUID directory remains unchanged)",
			Args:  cobra.ExactArgs(2),
			RunE: func(_ *cobra.Command, args []string) error {
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				prof, err := svc.RenameProfile(args[0], args[1], icon, color)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(prof, func(w io.Writer) {
					writef(w, "Renamed profile to %q (%s)\n", prof.Name, prof.ID)
				})
			},
		}
		renameCmd.Flags().StringVar(&icon, "icon", "", "Updated icon hint")
		renameCmd.Flags().StringVar(&color, "color", "", "Updated color hint")
		profileCmd.AddCommand(renameCmd)
	}

	profileCmd.AddCommand(&cobra.Command{
		Use:   "default <id-or-name>",
		Short: "Set default Vault profile",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			prof, err := svc.SetDefaultProfile(args[0])
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(prof, func(w io.Writer) {
				writef(w, "Default profile set to %q (%s)\n", prof.Name, prof.ID)
			})
		},
	})

	{
		var confirmDelete, useHardware, forceCorrupt bool
		var passwordFile, hardwareSlot string
		deleteCmd := &cobra.Command{
			Use:   "delete <id-or-name>",
			Short: "Permanently delete a Vault profile and its data",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if !confirmDelete {
					return rc.emitFail(nil, errors.New("pass --yes to confirm permanent vault profile deletion"), nil)
				}
				slotID := strings.TrimSpace(hardwareSlot)
				hwRequested := useHardware || slotID != ""
				if hwRequested && strings.TrimSpace(passwordFile) != "" {
					return rc.emitFail(nil, errors.New("--hardware/--slot and --password-file are mutually exclusive"), nil)
				}
				svc, err := rc.openService()
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				policy, err := svc.InspectProfileDeletePolicy(args[0])
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				var authOpts app.DeleteProfileAuth
				if forceCorrupt {
					if !policy.Corrupted {
						return rc.emitFail(nil, errors.New("--force-corrupt is only allowed for a genuinely corrupted/unreadable vault profile"), nil)
					}
					if hwRequested || strings.TrimSpace(passwordFile) != "" {
						return rc.emitFail(nil, errors.New("--force-corrupt cannot be combined with --hardware, --slot, or --password-file"), nil)
					}
					authOpts.ConfirmCorruptName = policy.ProfileName
				} else if policy.Initialized {
					if policy.Corrupted {
						return rc.emitFail(nil, fmt.Errorf("vault profile %q appears corrupted (%s); pass --yes --force-corrupt to force-delete it", policy.ProfileName, policy.CorruptReason), nil)
					}
					if policy.HighSecurityPerOp {
						if strings.TrimSpace(passwordFile) != "" {
							return rc.emitFail(nil, errors.New("High-Security vault deletion requires hardware confirmation; --password-file cannot be used"), nil)
						}
						authOpts.UseHardware = true
						authOpts.HardwareSlotID = slotID
					} else if hwRequested {
						authOpts.UseHardware = true
						authOpts.HardwareSlotID = slotID
					} else if strings.TrimSpace(passwordFile) != "" {
						raw, err := app.ReadRestrictedSecretFile(passwordFile, 4096)
						if err != nil {
							return rc.emitFail(nil, fmt.Errorf("read password file: %w", err), nil)
						}
						defer crypto.ZeroBytes(raw)
						authOpts.Password = strings.TrimRight(string(raw), "\r\n")
					} else {
						pw, err := prompt.ReadSecretContext(cmd.Context(), "Master password to confirm permanent vault deletion")
						if err != nil {
							return rc.emitFail(nil, err, nil)
						}
						authOpts.Password = pw
					}
				}
				prof, err := svc.DeleteProfile(cmd.Context(), policy.ProfileID, authOpts)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				return rc.emitOK(prof, func(w io.Writer) {
					writef(w, "Deleted profile %q (%s)\n", prof.Name, prof.ID)
				})
			},
		}
		deleteCmd.Flags().BoolVar(&confirmDelete, "yes", false, "Confirm deletion")
		deleteCmd.Flags().StringVar(&passwordFile, "password-file", "", "0600 file containing the vault master password (required for non-interactive deletion of initialized vaults)")
		deleteCmd.Flags().BoolVar(&useHardware, "hardware", false, "Confirm deletion using an enrolled hardware unlock device")
		deleteCmd.Flags().StringVar(&hardwareSlot, "slot", "", "Optional hardware slot ID or label (--hardware)")
		deleteCmd.Flags().BoolVar(&forceCorrupt, "force-corrupt", false, "Force-delete a genuinely corrupted/unreadable vault profile (requires --yes; rejected on healthy vaults)")
		profileCmd.AddCommand(deleteCmd)
	}

	return profileCmd
}

// ---- vault ----

func (rc *rootContext) newVaultCmd() *cobra.Command {
	vaultCmd := &cobra.Command{
		Use:   "vault",
		Short: "Initialize, inspect, recover, and manage Vault security",
	}

	vaultCmd.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Display Vault initialization, key count, hardware slots, and settings",
		RunE: func(_ *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			st, err := svc.Status()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			resp := vaultStatusResponse{Status: st}
			if st.Index != nil {
				allow := !st.Index.Settings.DisableHardwareRecovery
				resp.AllowHardwareRecovery = &allow
			}
			return rc.emitOK(resp, func(w io.Writer) {
				writef(w, "Data Dir:    %s\n", st.DataDir)
				if st.Profile != nil {
					writef(w, "Profile:     %s (%s)\n", pgp.SanitizeUIDDisplay(st.Profile.Name), st.Profile.ID)
				}
				writef(w, "Initialized: %t\n", st.Initialized)
				if st.Index != nil {
					writef(w, "Account:     %s (epoch=%d, seq=%d)\n", pgp.SanitizeUIDDisplay(st.Index.Username), st.Index.KeyEpoch, st.Index.CommitSeq)
					writef(w, "Keys:        %d (default=%s)\n", len(st.Index.Keys), st.Index.DefaultSigningKey)
					writef(w, "HW Slots:    %d (high-sec per-op=%t, allow_hardware_recovery=%t)\n", len(st.Index.HardwareSlots), st.Index.Settings.HighSecurityPerOp, !st.Index.Settings.DisableHardwareRecovery)
					writef(w, "Recovery:    %d unused codes, offline hint=%s\n", st.Index.UnusedRecoveryCodes, st.Index.RecoveryKeyHint)
				}
			})
		},
	})

	var initUsername string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize a new Vault with master password, TOTP, 80-bit recovery codes, and offline recovery key",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if strings.TrimSpace(initUsername) == "" {
				initUsername, err = prompt.ReadLineContext(cmd.Context(), "Vault account username")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			}
			pw, err := prompt.ReadConfirmedSecretContext(cmd.Context(), "New master password (>=12 chars)", "Confirm master password")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			res, err := svc.InitVault(cmd.Context(), vault.InitOptions{
				Username: initUsername,
				Password: pw,
			})
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(newVaultInitResponse(res), func(w io.Writer) {
				writef(w, "Initialized vault %s for %s\n", res.Snapshot.Pointer.VaultID, res.Snapshot.State.Username)
				writef(w, "TOTP Secret:          %s\n", res.TOTPSecret)
				writef(w, "TOTP URL:             %s\n", res.TOTPProvisionURL)
				writef(w, "Offline Recovery Key: %s\n", res.OfflineRecoveryKey)
				writeLine(w, "Single-Use Recovery Codes:")
				for _, c := range res.RecoveryCodes {
					writef(w, "  %s\n", c)
				}
			})
		},
	}
	initCmd.Flags().StringVar(&initUsername, "username", "", "Vault account username")
	vaultCmd.AddCommand(initCmd)

	var rotateRootKey bool
	chgPwCmd := &cobra.Command{
		Use:   "change-password",
		Short: "Change Vault master password (optionally rotating rootKey)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			curPw, err := prompt.ReadSecretContext(cmd.Context(), "Current master password")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			newPw, err := prompt.ReadConfirmedSecretContext(cmd.Context(), "New master password (>=12 chars)", "Confirm new master password")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			newRec, invSlots, err := svc.ChangePassword(cmd.Context(), curPw, newPw, rotateRootKey, "")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			data := map[string]any{
				"rotated_root_key":         rotateRootKey,
				"new_offline_recovery_key": newRec,
				"invalidated_hw_slots":     invSlots,
			}
			return rc.emitOK(data, func(w io.Writer) {
				writeLine(w, "Master password updated.")
				if newRec != "" {
					writef(w, "New Offline Recovery Key: %s\n", newRec)
				}
				if len(invSlots) > 0 {
					writef(w, "Invalidated hardware slots (re-enroll required): %s\n", strings.Join(invSlots, ", "))
				}
			})
		},
	}
	chgPwCmd.Flags().BoolVar(&rotateRootKey, "rotate-root-key", false, "Rotate rootKey (invalidates all old slots and issues new offline recovery key)")
	vaultCmd.AddCommand(chgPwCmd)

	var recoverMode, recoverSlot, recoverUsername string
	var rotateRecOnRecover, resetTOTPOnRecover, totpOnlyOnRecover bool
	recoverCmd := &cobra.Command{
		Use:   "recover",
		Short: "Recover Vault access via offline recovery key, hardware Passkey, or password + recovery code",
		RunE: func(cmd *cobra.Command, _ []string) error {
			mode := strings.ToLower(strings.TrimSpace(recoverMode))
			if mode == "" {
				mode = "offline"
			}
			switch mode {
			case "offline", "hardware", "password":
			default:
				return rc.emitFail(nil, fmt.Errorf("unsupported recovery mode %q (expected offline, hardware, or password)", recoverMode), nil)
			}
			if mode != "hardware" && (totpOnlyOnRecover || strings.TrimSpace(recoverSlot) != "") {
				return rc.emitFail(nil, errors.New("--totp-only and --slot can only be used with --mode hardware"), nil)
			}
			if mode != "password" && strings.TrimSpace(recoverUsername) != "" {
				return rc.emitFail(nil, errors.New("--username can only be used with --mode password"), nil)
			}

			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}

			var res *vault.OfflineRecoveryResult
			switch mode {
			case "offline":
				recKey, err := prompt.ReadSecretContext(cmd.Context(), "Offline recovery key")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				newPw, err := prompt.ReadConfirmedSecretContext(cmd.Context(), "New master password (>=12 chars)", "Confirm new master password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				res, err = svc.RecoverWithOfflineKey(cmd.Context(), vault.OfflineRecoveryOptions{
					OfflineRecoveryKey: recKey,
					NewPassword:        newPw,
					RotateRecoveryKey:  rotateRecOnRecover,
					ResetTOTP:          resetTOTPOnRecover,
				})
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			case "hardware":
				opts := vault.HardwareRecoveryOptions{
					SlotID: strings.TrimSpace(recoverSlot),
				}
				if totpOnlyOnRecover {
					opts.ResetPassword = false
					opts.ResetTOTP = true
					opts.NewPassword = ""
					opts.RotateRecoveryKey = false
				} else {
					if cmd.Flags().Changed("rotate-recovery-key") && !rotateRecOnRecover {
						return rc.emitFail(nil, errors.New("hardware password recovery rotates the vault root key and always issues a new offline recovery key; omit --rotate-recovery-key=false"), nil)
					}
					newPw, err := prompt.ReadConfirmedSecretContext(cmd.Context(), "New master password (>=12 chars)", "Confirm new master password")
					if err != nil {
						return rc.emitFail(nil, err, nil)
					}
					if len(newPw) < 12 {
						return rc.emitFail(nil, errors.New("new master password must be at least 12 characters"), nil)
					}
					opts.ResetPassword = true
					opts.NewPassword = newPw
					opts.ResetTOTP = resetTOTPOnRecover
					opts.RotateRecoveryKey = true
				}
				res, err = svc.RecoverWithHardware(cmd.Context(), opts)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			case "password":
				username := strings.TrimSpace(recoverUsername)
				if username == "" {
					st, err := svc.Status()
					if err != nil {
						return rc.emitFail(nil, err, nil)
					}
					if !st.Initialized {
						return rc.emitFail(nil, vault.ErrVaultNotInitialized, nil)
					}
					if st.Index != nil {
						username = st.Index.Username
					}
				}
				pw, err := prompt.ReadSecretContext(cmd.Context(), "Vault master password")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				recoveryCode, err := prompt.ReadSecretContext(cmd.Context(), "Single-use recovery code")
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				res, err = svc.RecoverTOTPWithPassword(cmd.Context(), username, pw, recoveryCode)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
			}

			return rc.emitOK(newVaultRecoverResponse(res), func(w io.Writer) {
				if mode == "password" || totpOnlyOnRecover {
					writef(w, "Vault TOTP reset (key_epoch=%d).\n", res.Snapshot.State.KeyEpoch)
				} else {
					writef(w, "Vault recovered (new key_epoch=%d).\n", res.Snapshot.State.KeyEpoch)
				}
				if res.NewRecoveryKey != "" {
					writef(w, "New Offline Recovery Key: %s\n", res.NewRecoveryKey)
				}
				if res.NewTOTPSecret != "" {
					writef(w, "New TOTP Secret: %s\n", res.NewTOTPSecret)
				}
				if res.NewTOTPURL != "" {
					writef(w, "New TOTP URL: %s\n", res.NewTOTPURL)
				}
				if len(res.NewRecoveryCodes) > 0 {
					writeLine(w, "New Single-Use Recovery Codes:")
					for _, c := range res.NewRecoveryCodes {
						writef(w, "  %s\n", c)
					}
				}
				if len(res.InvalidatedHWSlots) > 0 {
					writef(w, "Invalidated hardware slots (re-enroll required): %s\n", strings.Join(res.InvalidatedHWSlots, ", "))
				}
			})
		},
	}
	recoverCmd.Flags().StringVar(&recoverMode, "mode", "offline", "Recovery mode: offline, hardware, or password")
	recoverCmd.Flags().StringVar(&recoverSlot, "slot", "", "Optional hardware slot ID or label (--mode hardware)")
	recoverCmd.Flags().BoolVar(&totpOnlyOnRecover, "totp-only", false, "Reset only TOTP and recovery codes without changing master password (--mode hardware)")
	recoverCmd.Flags().StringVar(&recoverUsername, "username", "", "Vault account username (--mode password; defaults to vault username)")
	recoverCmd.Flags().BoolVar(&rotateRecOnRecover, "rotate-recovery-key", true, "Issue a brand-new offline recovery key")
	recoverCmd.Flags().BoolVar(&resetTOTPOnRecover, "reset-totp", false, "Reset TOTP secret and single-use recovery codes")
	vaultCmd.AddCommand(recoverCmd)

	var allowHWRecovery bool
	settingsCmd := &cobra.Command{
		Use:   "settings",
		Short: "View or update Vault security settings",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			st, err := svc.Status()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if !st.Initialized || st.Index == nil {
				return rc.emitFail(nil, vault.ErrVaultNotInitialized, nil)
			}

			cfg := st.Index.Settings
			changed := cmd.Flags().Changed("allow-hardware-recovery")
			if changed {
				if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
					return rc.emitFail(nil, err, nil)
				}
				defer svc.Lock()
				cfg.DisableHardwareRecovery = !allowHWRecovery
				updated, err := svc.UpdateSettings(cmd.Context(), cfg)
				if err != nil {
					return rc.emitFail(nil, err, nil)
				}
				cfg = *updated
			}
			resp := newVaultSettingsResponse(cfg)
			return rc.emitOK(resp, func(w io.Writer) {
				if changed {
					writeLine(w, "Vault settings updated.")
				}
				writef(w, "Allow Hardware Recovery: %t\n", resp.AllowHardwareRecovery)
				writef(w, "High-Security Per-Op:    %t\n", resp.HighSecurityPerOp)
				writef(w, "Auto-Lock Minutes:       %d\n", resp.AutoLockMinutes)
				writef(w, "Close To Tray:           %t\n", resp.CloseToTray)
				writef(w, "Clipboard Clear Seconds: %d\n", resp.ClipboardClearSeconds)
				writef(w, "Expiry Warn Days:        %d\n", resp.ExpiryWarnDays)
				if resp.Language != "" {
					writef(w, "Language:                %s\n", resp.Language)
				}
			})
		},
	}
	settingsCmd.Flags().BoolVar(&allowHWRecovery, "allow-hardware-recovery", true, "Allow hardware Passkey slots to recover credentials and backups")
	vaultCmd.AddCommand(settingsCmd)

	vaultCmd.AddCommand(&cobra.Command{
		Use:   "rotate-totp",
		Short: "Rotate Vault TOTP secret with two-phase verification",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()

			pending, err := svc.BeginRotateTOTP(cmd.Context())
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer pending.Zeroize()
			writef(rc.errOut, "New TOTP Secret: %s\nProvision URL: %s\n", pending.Secret, pending.ProvisionURL)
			code, err := prompt.ReadLineContext(cmd.Context(), "Enter 6-digit code from authenticator to confirm")
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := svc.CommitRotateTOTP(cmd.Context(), pending.ExpectedCommitSeq, pending.Secret, code); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(map[string]any{
				"rotated":       true,
				"totp_secret":   pending.Secret,
				"provision_url": pending.ProvisionURL,
			}, func(w io.Writer) {
				writeLine(w, "TOTP secret rotated successfully.")
			})
		},
	})

	var rotOffline bool
	rotRecCmd := &cobra.Command{
		Use:   "rotate-recovery",
		Short: "Regenerate 8 single-use 80-bit Argon2id recovery codes (and optionally offline recovery key)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			if err := rc.unlockForCommand(cmd.Context(), svc); err != nil {
				return rc.emitFail(nil, err, nil)
			}
			defer svc.Lock()

			codes, offlineKey, err := svc.RotateRecoveryCodes(cmd.Context(), rotOffline)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(map[string]any{"recovery_codes": codes, "new_offline_recovery_key": offlineKey}, func(w io.Writer) {
				writeLine(w, "New single-use recovery codes:")
				for _, c := range codes {
					writef(w, "  %s\n", c)
				}
				if offlineKey != "" {
					writef(w, "New Offline Recovery Key: %s\n", offlineKey)
				}
			})
		},
	}
	rotRecCmd.Flags().BoolVar(&rotOffline, "rotate-offline-key", false, "Also rotate the offline recovery key")
	vaultCmd.AddCommand(rotRecCmd)

	return vaultCmd
}

// ---- audit ----

func (rc *rootContext) newAuditCmd() *cobra.Command {
	var limit int
	auditCmd := &cobra.Command{
		Use:   "audit",
		Short: "Inspect Vault audit logs",
	}
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List recent audit events",
		RunE: func(_ *cobra.Command, _ []string) error {
			svc, err := rc.openService()
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			res, err := svc.ListAudit(limit)
			if err != nil {
				return rc.emitFail(nil, err, nil)
			}
			return rc.emitOK(res, func(w io.Writer) {
				for _, ev := range res.Events {
					writef(w, "%s  %-22s  %-6s  %s  %s\n",
						ev.Timestamp.Format(time.RFC3339),
						pgp.SanitizeUIDDisplay(ev.Action),
						pgp.SanitizeUIDDisplay(ev.Status),
						pgp.SanitizeUIDDisplay(ev.Account),
						pgp.SanitizeUIDDisplay(audit.FormatDetails(ev.Details)))
				}
				if res.SkippedLines > 0 {
					writef(w, "(skipped %d malformed/oversized audit lines)\n", res.SkippedLines)
				}
			})
		},
	}
	listCmd.Flags().IntVar(&limit, "limit", 50, "Maximum recent audit events to show")
	auditCmd.AddCommand(listCmd)
	return auditCmd
}
