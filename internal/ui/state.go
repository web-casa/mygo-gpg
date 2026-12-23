package ui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"
	mui "github.com/egoist/mygo/ui"
	"github.com/egoist/mygo/ui/command"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/apt"
	"github.com/web-casa/mygo-gpg/internal/audit"
	"github.com/web-casa/mygo-gpg/internal/backup"
	"github.com/web-casa/mygo-gpg/internal/buildinfo"
	"github.com/web-casa/mygo-gpg/internal/crypto"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	"github.com/web-casa/mygo-gpg/internal/i18n"
	"github.com/web-casa/mygo-gpg/internal/pgp"
	"github.com/web-casa/mygo-gpg/internal/rpm"
	"github.com/web-casa/mygo-gpg/internal/vault"
)

// verifyBannerKind distinguishes valid, invalid, and unsigned text crypto verification states.
type verifyBannerKind int

const (
	verifyNone verifyBannerKind = iota
	verifyValid
	verifyUnsigned
	verifyInvalid
)

// PlatformHooks decouples OS dialogs, clipboard, tray refresh, and window callbacks
// from the view layer so headless tests run cleanly without a display server.
type PlatformHooks struct {
	Clipboard        ClipboardBackend
	OpenDialog       func(opts mygo.OpenDialogOptions) ([]string, error)
	SaveDialog       func(opts mygo.SaveDialogOptions) (string, error)
	OnTrayRefresh    func()
	InitialLocale    string
	SyncAsyncForTest bool // when true, runAsync runs inline for deterministic fast tests
}

// DefaultPlatformHooks binds native MyGo OS services for the desktop executable.
func DefaultPlatformHooks() PlatformHooks {
	return PlatformHooks{
		Clipboard:  MyGoClipboard{},
		OpenDialog: mygo.Dialog.Open,
		SaveDialog: mygo.Dialog.Save,
	}
}

// App holds all reactive UI state and orchestrates non-blocking calls into *app.Service.
type App struct {
	svc   *app.Service
	hooks PlatformHooks
	clip  *SecureClipboard

	ctxMu         sync.Mutex
	uiCtx         *mui.Context
	lockCancel    func()
	lockTickGen   uint64
	lockTickSync  int
	lockLastWall  time.Time
	pendingScrub  atomic.Bool

	trayMu       sync.RWMutex
	trayLang     i18n.Lang
	trayUnlocked bool
	trayRemSec   int

	localeBound      bool
	userLangOverride bool

	opMu     sync.Mutex
	opGen    uint64 // Monotonic generation incremented on LockNow() / SwitchProfile() to reject stale async results
	opCancel context.CancelFunc

	pinMu     sync.Mutex
	pinRespCh chan pinPromptResult

	// Core navigation & chrome state
	lang             *mui.Signal[i18n.Lang]
	route            *mui.Signal[string]
	sidebarCollapsed *mui.Signal[bool]
	pal              *command.State

	// Vault & Backend Snapshot Signals
	status            *mui.Signal[*app.Status]
	profiles          *mui.Signal[*vault.ProfilesIndex]
	activeProfileID   *mui.Signal[string]
	keys              *mui.Signal[[]pgp.KeySummary]
	defaultSigningKey *mui.Signal[string]
	selectedKeyFpr    *mui.Signal[string]
	keySearch         *mui.Signal[string]
	auditEntries      *mui.Signal[[]audit.Event]
	auditFilter       *mui.Signal[string]
	auditMalformed    *mui.Signal[int]
	autoLockSeconds   *mui.Signal[int]
	closeToTray       *mui.Signal[bool]
	clipTTLSeconds    *mui.Signal[int]

	// Busy / Progress / Update Check
	busy       *mui.Signal[bool]
	busyLabel  *mui.Signal[string]
	opIntent   *mui.Signal[string]
	progress   *mui.Signal[float64]
	updateInfo *mui.Signal[*buildinfo.ReleaseInfo]

	// Unlock Gate State (wiped on Lock/Unlock)
	unlockUser        *mui.Signal[string]
	unlockPass        *mui.Signal[string]
	unlockShowPass    *mui.Signal[bool]
	unlockCode        *mui.Signal[string]
	unlockUseRecovery *mui.Signal[bool]
	unlockError       *mui.Signal[string]

	// Crypto Workbench State
	cryptoTab        *mui.Signal[int]
	textInput        *mui.Signal[string]
	textOutput       *mui.Signal[string]
	textRecipient    *mui.Signal[string]
	textSigner       *mui.Signal[string]
	textSymPass      *mui.Signal[string]
	textKeyPass      *mui.Signal[string]
	textVerifyStatus *mui.Signal[string]
	textVerifyKind   *mui.Signal[verifyBannerKind]
	fileDropOver     *mui.Signal[bool]
	fileInputPath    *mui.Signal[string]
	fileOutputPath   *mui.Signal[string]
	fileSigPath      *mui.Signal[string]
	fileArmor        *mui.Signal[bool]
	fileRequireSig   *mui.Signal[bool]
	fileResultText   *mui.Signal[string]

	// Package Signing Studio (RPM & DEB/APT)
	pkgTab           *mui.Signal[int]
	rpmDropOver      *mui.Signal[bool]
	rpmFiles         *mui.Signal[[]string]
	rpmSigner        *mui.Signal[string]
	rpmKeyPass       *mui.Signal[string]
	rpmResults       *mui.Signal[[]string]
	repomdPath       *mui.Signal[string]
	repomdResult     *mui.Signal[string]
	debInspectPath   *mui.Signal[string]
	debInspectResult *mui.Signal[*apt.DebPackage]
	aptDropOver      *mui.Signal[bool]
	aptDebFiles      *mui.Signal[[]string]
	aptSigner        *mui.Signal[string]
	aptKeyPass       *mui.Signal[string]
	aptLayout        *mui.Signal[string]
	aptSuite         *mui.Signal[string]
	aptCodename      *mui.Signal[string]
	aptComponent     *mui.Signal[string]
	aptOrigin        *mui.Signal[string]
	aptLabel         *mui.Signal[string]
	aptValidDays     *mui.Signal[string]
	aptOutDir        *mui.Signal[string]
	aptExportPubKey  *mui.Signal[bool]
	aptBuildResult   *mui.Signal[string]
	aptVerifyDir     *mui.Signal[string]
	aptVerifySuite   *mui.Signal[string]
	aptVerifyDebs    *mui.Signal[bool]
	aptVerifyResult  *mui.Signal[string]

	// Backup & Restore State
	backupExportAuthMode  *mui.Signal[string] // "password", "hardware", "offline_key"
	backupExportHWSlotID  *mui.Signal[string]
	backupExportPath      *mui.Signal[string]
	backupExportPass      *mui.Signal[string]
	backupExportTOTP      *mui.Signal[string]
	backupExportOffline   *mui.Signal[string]
	backupExportOverwrite *mui.Signal[bool]
	backupRestorePath     *mui.Signal[string]
	backupRestoreMode     *mui.Signal[string]
	backupRestoreHWSlotID *mui.Signal[string]
	backupRestoreUser     *mui.Signal[string]
	backupRestorePass     *mui.Signal[string]
	backupRestoreTOTP     *mui.Signal[string]
	backupRestoreOffKey   *mui.Signal[string]
	backupRestoreNewPwd   *mui.Signal[string]
	backupRestoreNewPwd2  *mui.Signal[string]
	backupRestoreResetTOTP *mui.Signal[bool]
	backupRestoreRotOffKey *mui.Signal[bool]
	backupInspectResult   *mui.Signal[*backup.InspectResult]
	backupInspectPath     *mui.Signal[string]
	backupInspectErr      *mui.Signal[string]
	backupExportWarnings  *mui.Signal[[]string]
	backupRestoreWarnings *mui.Signal[[]string]
	restoreForceOverwrite *mui.Signal[bool]
	backupStatusMsg       *mui.Signal[string]

	// Audit & Settings Tab + Editable Settings Form
	auditTab           *mui.Signal[int]
	setAutoLockMin     *mui.Signal[string]
	setClipClearSec    *mui.Signal[string]
	setCloseToTray     *mui.Signal[bool]
	setHighSecPerOp    *mui.Signal[bool]
	setAllowHWRecovery *mui.Signal[bool]
	settingsErr        *mui.Signal[string]

	// Modals & Wizards
	modalInitOpen              *mui.Signal[bool]
	initResult                 *mui.Signal[*vault.InitResult]
	initQRBitmap               *mui.Signal[*mui.Bitmap]
	initResultAck              *mui.Signal[bool]
	pendingCredentialsLostWarn *mui.Signal[bool]
	modalGenKeyOpen      *mui.Signal[bool]
	modalImportKeyOpen   *mui.Signal[bool]
	modalWKDOpen         *mui.Signal[bool]
	wkdResult            *mui.Signal[*pgp.LookupResult]
	modalExportPrivOpen     *mui.Signal[bool]
	modalExportGitHubOpen   *mui.Signal[bool]
	modalExportGitHubResult *mui.Signal[*app.ExportForGitHubResult]
	ghExportScope           *mui.Signal[string] // "signing", "decrypt", "signing_decrypt", "selected"
	ghExportSubkeyID        *mui.Signal[string]
	ghExportTemplate        *mui.Signal[string] // "file-sign", "rpm-sign", "apt-repo", "ci-decrypt", "gpg-compat"
	ghExportDelivery        *mui.Signal[string] // "env", "file-0600"
	ghExportEncoding        *mui.Signal[string] // "armor", "base64"
	ghExportAutoPass        *mui.Signal[bool]
	ghExportCustomPass1     *mui.Signal[string]
	ghExportCustomPass2     *mui.Signal[string]
	ghExportKeyPass         *mui.Signal[string]
	ghExportRepoSlug        *mui.Signal[string]
	ghExportShowSecret      *mui.Signal[bool]
	ghExportSnippetTab      *mui.Signal[string] // "yaml", "gh"
	ghExportFormErr         *mui.Signal[string]
	modalRotateSubMode      *mui.Signal[string] // "", "sign", "encrypt"
	modalRevokeSubFpr    *mui.Signal[string]
	modalRemoveHWSlotID  *mui.Signal[string]
	modalFIDO2PINOpen    *mui.Signal[bool]
	fido2PINInput        *mui.Signal[string]
	modalChangePassOpen  *mui.Signal[bool]
	modalRotateTOTPOpen  *mui.Signal[bool]
	pendingTOTP          *mui.Signal[*app.PendingTOTPRotation]
	pendingTOTPBitmap    *mui.Signal[*mui.Bitmap]
	modalRecoveryOutOpen  *mui.Signal[bool]
	recoveryOutTOTPSecret *mui.Signal[string]
	recoveryOutTOTPURL    *mui.Signal[string]
	recoveryOutTOTPBitmap *mui.Signal[*mui.Bitmap]
	recoveryOutCodes      *mui.Signal[[]string]
	recoveryOutOffline    *mui.Signal[string]
	modalOfflineRecOpen  *mui.Signal[bool]
	recoverMode          *mui.Signal[string] // "hardware", "password_totp", "offline"
	recoverHWSlotID      *mui.Signal[string]
	recoverHWAction      *mui.Signal[string] // "reset_password", "totp_only"
	recoverHWResetTOTP   *mui.Signal[bool]
	recoverOffRotateKey  *mui.Signal[bool]
	recoverOffResetTOTP  *mui.Signal[bool]
	recoverUsername      *mui.Signal[string]
	recoverCurPass       *mui.Signal[string]
	recoverCode          *mui.Signal[string]
	recoverOffKey        *mui.Signal[string]
	recoverNewPwd1       *mui.Signal[string]
	recoverNewPwd2       *mui.Signal[string]
	recoverFormErr       *mui.Signal[string]
	modalMigrateOpen     *mui.Signal[bool]
	migrateResult        *mui.Signal[*backup.MigrateGPGToolsResult]
	migrateQRBitmap      *mui.Signal[*mui.Bitmap]
	migrateResultAck     *mui.Signal[bool]
	modalProfileMode             *mui.Signal[string] // "", "create", "rename"
	modalProfileTargetID         *mui.Signal[string]
	modalProfileInitName         *mui.Signal[string]
	alertDeleteKeyOpen           *mui.Signal[bool]
	alertDeleteKeyFpr            *mui.Signal[string]
	alertDeleteProfOpen          *mui.Signal[bool]
	alertDeleteProfID            *mui.Signal[string]
	alertDeleteProfName          *mui.Signal[string]
	alertDeleteProfInit          *mui.Signal[bool]
	alertDeleteProfHighSec       *mui.Signal[bool]
	alertDeleteProfHasHW         *mui.Signal[bool]
	alertDeleteProfUseHW         *mui.Signal[bool]
	alertDeleteProfCorrupt       *mui.Signal[bool]
	alertDeleteProfCorruptReason *mui.Signal[string]
	alertDeleteProfIsLast        *mui.Signal[bool]
	alertDeleteProfConfirmName   *mui.Signal[string]
	alertDeleteProfPass          *mui.Signal[string]
}

// NewApp constructs the reactive UI controller backed by svc.
func NewApp(svc *app.Service, hooks PlatformHooks) *App {
	lang := i18n.DetectOSLocale(hooks.InitialLocale)
	a := &App{
		svc:   svc,
		hooks: hooks,

		lang:             mui.NewSignal(lang),
		route:            mui.NewSignal("overview"),
		sidebarCollapsed: mui.NewSignal(false),
		pal:              command.NewState(),

		status:            mui.NewSignal[*app.Status](nil),
		profiles:          mui.NewSignal[*vault.ProfilesIndex](nil),
		activeProfileID:   mui.NewSignal(""),
		keys:              mui.NewSignalFunc[[]pgp.KeySummary](nil, nil),
		defaultSigningKey: mui.NewSignal(""),
		selectedKeyFpr:    mui.NewSignal(""),
		keySearch:         mui.NewSignal(""),
		auditEntries:      mui.NewSignalFunc[[]audit.Event](nil, nil),
		auditFilter:       mui.NewSignal(""),
		auditMalformed:    mui.NewSignal(0),
		autoLockSeconds:   mui.NewSignal(0),
		closeToTray:       mui.NewSignal(true),
		clipTTLSeconds:    mui.NewSignal(30),

		busy:       mui.NewSignal(false),
		busyLabel:  mui.NewSignal(""),
		opIntent:   mui.NewSignal(""),
		progress:   mui.NewSignal(0.0),
		updateInfo: mui.NewSignal[*buildinfo.ReleaseInfo](nil),

		unlockUser:        mui.NewSignal(""),
		unlockPass:        mui.NewSignal(""),
		unlockShowPass:    mui.NewSignal(false),
		unlockCode:        mui.NewSignal(""),
		unlockUseRecovery: mui.NewSignal(false),
		unlockError:       mui.NewSignal(""),

		cryptoTab:        mui.NewSignal(0),
		textInput:        mui.NewSignal(""),
		textOutput:       mui.NewSignal(""),
		textRecipient:    mui.NewSignal(""),
		textSigner:       mui.NewSignal("__default__"),
		textSymPass:      mui.NewSignal(""),
		textKeyPass:      mui.NewSignal(""),
		textVerifyStatus: mui.NewSignal(""),
		textVerifyKind:   mui.NewSignal(verifyNone),
		fileDropOver:     mui.NewSignal(false),
		fileInputPath:    mui.NewSignal(""),
		fileOutputPath:   mui.NewSignal(""),
		fileSigPath:      mui.NewSignal(""),
		fileArmor:        mui.NewSignal(false),
		fileRequireSig:   mui.NewSignal(false),
		fileResultText:   mui.NewSignal(""),

		pkgTab:           mui.NewSignal(0),
		rpmDropOver:      mui.NewSignal(false),
		rpmFiles:         mui.NewSignalFunc[[]string](nil, slices.Equal),
		rpmSigner:        mui.NewSignal("__default__"),
		rpmKeyPass:       mui.NewSignal(""),
		rpmResults:       mui.NewSignalFunc[[]string](nil, slices.Equal),
		repomdPath:       mui.NewSignal(""),
		repomdResult:     mui.NewSignal(""),
		debInspectPath:   mui.NewSignal(""),
		debInspectResult: mui.NewSignal[*apt.DebPackage](nil),
		aptDropOver:      mui.NewSignal(false),
		aptDebFiles:      mui.NewSignalFunc[[]string](nil, slices.Equal),
		aptSigner:        mui.NewSignal("__default__"),
		aptKeyPass:       mui.NewSignal(""),
		aptLayout:        mui.NewSignal(string(apt.LayoutStandard)),
		aptSuite:         mui.NewSignal("stable"),
		aptCodename:      mui.NewSignal("stable"),
		aptComponent:     mui.NewSignal("main"),
		aptOrigin:        mui.NewSignal("mygo-gpg"),
		aptLabel:         mui.NewSignal("mygo-gpg"),
		aptValidDays:     mui.NewSignal("30"),
		aptOutDir:        mui.NewSignal(""),
		aptExportPubKey:  mui.NewSignal(true),
		aptBuildResult:   mui.NewSignal(""),
		aptVerifyDir:     mui.NewSignal(""),
		aptVerifySuite:   mui.NewSignal("stable"),
		aptVerifyDebs:    mui.NewSignal(true),
		aptVerifyResult:  mui.NewSignal(""),

		backupExportAuthMode:   mui.NewSignal(string(backup.ExportAuthPassword)),
		backupExportHWSlotID:   mui.NewSignal(""),
		backupExportPath:       mui.NewSignal(""),
		backupExportPass:       mui.NewSignal(""),
		backupExportTOTP:       mui.NewSignal(""),
		backupExportOffline:    mui.NewSignal(""),
		backupExportOverwrite:  mui.NewSignal(false),
		backupRestorePath:      mui.NewSignal(""),
		backupRestoreMode:      mui.NewSignal(string(backup.ModeNormal)),
		backupRestoreHWSlotID:  mui.NewSignal(""),
		backupRestoreUser:      mui.NewSignal(""),
		backupRestorePass:      mui.NewSignal(""),
		backupRestoreTOTP:      mui.NewSignal(""),
		backupRestoreOffKey:    mui.NewSignal(""),
		backupRestoreNewPwd:    mui.NewSignal(""),
		backupRestoreNewPwd2:   mui.NewSignal(""),
		backupRestoreResetTOTP: mui.NewSignal(true),
		backupRestoreRotOffKey: mui.NewSignal(false),
		backupInspectResult:    mui.NewSignal[*backup.InspectResult](nil),
		backupInspectPath:      mui.NewSignal(""),
		backupInspectErr:       mui.NewSignal(""),
		backupExportWarnings:   mui.NewSignalFunc[[]string](nil, slices.Equal),
		backupRestoreWarnings:  mui.NewSignalFunc[[]string](nil, slices.Equal),
		restoreForceOverwrite:  mui.NewSignal(false),
		backupStatusMsg:        mui.NewSignal(""),

		auditTab:           mui.NewSignal(0),
		setAutoLockMin:     mui.NewSignal("15"),
		setClipClearSec:    mui.NewSignal("30"),
		setCloseToTray:     mui.NewSignal(true),
		setHighSecPerOp:    mui.NewSignal(false),
		setAllowHWRecovery: mui.NewSignal(true),
		settingsErr:        mui.NewSignal(""),

		modalInitOpen:              mui.NewSignal(false),
		initResult:                 mui.NewSignal[*vault.InitResult](nil),
		initQRBitmap:               mui.NewSignal[*mui.Bitmap](nil),
		initResultAck:              mui.NewSignal(false),
		pendingCredentialsLostWarn: mui.NewSignal(false),
		modalGenKeyOpen:      mui.NewSignal(false),
		modalImportKeyOpen:   mui.NewSignal(false),
		modalWKDOpen:         mui.NewSignal(false),
		wkdResult:            mui.NewSignal[*pgp.LookupResult](nil),
		modalExportPrivOpen:     mui.NewSignal(false),
		modalExportGitHubOpen:   mui.NewSignal(false),
		modalExportGitHubResult: mui.NewSignal[*app.ExportForGitHubResult](nil),
		ghExportScope:           mui.NewSignal("signing"),
		ghExportSubkeyID:        mui.NewSignal(""),
		ghExportTemplate:        mui.NewSignal(string(app.GitHubTemplateFileSign)),
		ghExportDelivery:        mui.NewSignal(string(app.GitHubDeliveryEnv)),
		ghExportEncoding:        mui.NewSignal(string(app.GitHubEncodingArmor)),
		ghExportAutoPass:        mui.NewSignal(true),
		ghExportCustomPass1:     mui.NewSignal(""),
		ghExportCustomPass2:     mui.NewSignal(""),
		ghExportKeyPass:         mui.NewSignal(""),
		ghExportRepoSlug:        mui.NewSignal(""),
		ghExportShowSecret:      mui.NewSignal(false),
		ghExportSnippetTab:      mui.NewSignal("yaml"),
		ghExportFormErr:         mui.NewSignal(""),
		modalRotateSubMode:      mui.NewSignal(""),
		modalRevokeSubFpr:    mui.NewSignal(""),
		modalRemoveHWSlotID:  mui.NewSignal(""),
		modalFIDO2PINOpen:    mui.NewSignal(false),
		fido2PINInput:        mui.NewSignal(""),
		modalChangePassOpen:  mui.NewSignal(false),
		modalRotateTOTPOpen:  mui.NewSignal(false),
		pendingTOTP:          mui.NewSignal[*app.PendingTOTPRotation](nil),
		pendingTOTPBitmap:    mui.NewSignal[*mui.Bitmap](nil),
		modalRecoveryOutOpen:  mui.NewSignal(false),
		recoveryOutTOTPSecret: mui.NewSignal(""),
		recoveryOutTOTPURL:    mui.NewSignal(""),
		recoveryOutTOTPBitmap: mui.NewSignal[*mui.Bitmap](nil),
		recoveryOutCodes:      mui.NewSignalFunc[[]string](nil, slices.Equal),
		recoveryOutOffline:    mui.NewSignal(""),
		modalOfflineRecOpen:  mui.NewSignal(false),
		recoverMode:          mui.NewSignal("offline"),
		recoverHWSlotID:      mui.NewSignal(""),
		recoverHWAction:      mui.NewSignal("reset_password"),
		recoverHWResetTOTP:   mui.NewSignal(true),
		recoverOffRotateKey:  mui.NewSignal(true),
		recoverOffResetTOTP:  mui.NewSignal(true),
		recoverUsername:      mui.NewSignal(""),
		recoverCurPass:       mui.NewSignal(""),
		recoverCode:          mui.NewSignal(""),
		recoverOffKey:        mui.NewSignal(""),
		recoverNewPwd1:       mui.NewSignal(""),
		recoverNewPwd2:       mui.NewSignal(""),
		recoverFormErr:       mui.NewSignal(""),
		modalMigrateOpen:     mui.NewSignal(false),
		migrateResult:        mui.NewSignal[*backup.MigrateGPGToolsResult](nil),
		migrateQRBitmap:      mui.NewSignal[*mui.Bitmap](nil),
		migrateResultAck:     mui.NewSignal(false),
		modalProfileMode:             mui.NewSignal(""),
		modalProfileTargetID:         mui.NewSignal(""),
		modalProfileInitName:         mui.NewSignal(""),
		alertDeleteKeyOpen:           mui.NewSignal(false),
		alertDeleteKeyFpr:            mui.NewSignal(""),
		alertDeleteProfOpen:          mui.NewSignal(false),
		alertDeleteProfID:            mui.NewSignal(""),
		alertDeleteProfName:          mui.NewSignal(""),
		alertDeleteProfInit:          mui.NewSignal(false),
		alertDeleteProfHighSec:       mui.NewSignal(false),
		alertDeleteProfHasHW:         mui.NewSignal(false),
		alertDeleteProfUseHW:         mui.NewSignal(false),
		alertDeleteProfCorrupt:       mui.NewSignal(false),
		alertDeleteProfCorruptReason: mui.NewSignal(""),
		alertDeleteProfIsLast:        mui.NewSignal(false),
		alertDeleteProfConfirmName:   mui.NewSignal(""),
		alertDeleteProfPass:          mui.NewSignal(""),
	}
	a.pal.Height = 368
	a.syncPaletteLocale(lang)
	a.clip = NewSecureClipboard(hooks.Clipboard, func() {
		a.toastInfo(a.t("common.clipboard_cleared"))
	})
	if svc != nil {
		svc.SetFIDO2PINProvider(a.PromptFIDO2PIN)
		svc.SetIntentObserver(func(intent string) {
			a.postUI(func() {
				a.opIntent.Set(intent)
			})
		})
	}
	a.RefreshAll()
	return a
}

// SetTrayRefreshHook attaches the TrayController refresh callback after window creation.
func (a *App) SetTrayRefreshHook(fn func()) {
	a.hooks.OnTrayRefresh = fn
}

// CloseToTrayEnabled reports whether closing the main window should hide to tray instead of quitting.
func (a *App) CloseToTrayEnabled() bool {
	return a.closeToTray.Peek()
}

// SecureClipboard exposes the clipboard controller (also used by tests and shutdown hooks).
func (a *App) SecureClipboard() *SecureClipboard {
	return a.clip
}

// SetLanguage changes the runtime UI language immediately and updates Command Palette strings.
func (a *App) SetLanguage(l i18n.Lang) {
	a.userLangOverride = true
	a.localeBound = true
	a.lang.Set(l)
	a.syncPaletteLocale(l)
	a.notifyTray()
}

func (a *App) syncPaletteLocale(l i18n.Lang) {
	a.pal.Label = i18n.T(l, "cmd.palette.label")
	a.pal.Placeholder = i18n.T(l, "cmd.palette.placeholder")
	a.pal.EmptyText = i18n.T(l, "cmd.palette.empty")
}

// OpenCommandPalette updates localized palette copy and opens the Command Palette.
func (a *App) OpenCommandPalette() {
	a.syncPaletteLocale(a.lang.Peek())
	a.pal.Open.Set(true)
}

// Language returns the active language signal.
func (a *App) Language() *mui.Signal[i18n.Lang] {
	return a.lang
}

func (a *App) t(key string) string {
	return i18n.T(a.lang.Peek(), key)
}

func (a *App) tf(key string, args ...any) string {
	return i18n.Tf(a.lang.Peek(), key, args...)
}

// tr returns a reactive string closure suitable for ui.Text / ui.Button / Label / Placeholder.
func (a *App) tr(key string) func() string {
	return func() string { return i18n.T(a.lang.Get(), key) }
}

func (a *App) bindContext(c *mui.Context) {
	a.ctxMu.Lock()
	a.uiCtx = c
	a.ctxMu.Unlock()

	if !a.localeBound && a.hooks.InitialLocale == "" && !a.userLangOverride {
		if loc := c.Locale(); loc != "" {
			a.localeBound = true
			l := i18n.DetectOSLocale(loc)
			a.lang.Set(l)
			a.syncPaletteLocale(l)
			a.notifyTray()
		}
	}
	a.clip.BindScheduler(c.After)
	a.syncAutoLockTimer()
}

func (a *App) postUI(fn func()) {
	a.ctxMu.Lock()
	c := a.uiCtx
	a.ctxMu.Unlock()
	if c != nil {
		c.Post(fn)
		return
	}
	fn()
}

func (a *App) toastInfo(msg string) {
	a.ctxMu.Lock()
	c := a.uiCtx
	a.ctxMu.Unlock()
	if c != nil {
		c.AddToast(mui.Toast{Title: msg, Timeout: 4 * time.Second})
	}
}

func (a *App) toastError(err error) {
	if err == nil {
		return
	}
	a.ctxMu.Lock()
	c := a.uiCtx
	a.ctxMu.Unlock()
	if c != nil {
		c.AddToast(mui.Toast{Title: err.Error(), Type: "error", Timeout: 6 * time.Second})
	}
}

func (a *App) syncTraySnapshot() {
	lang := a.lang.Peek()
	unlocked := false
	if st := a.status.Peek(); st != nil {
		unlocked = st.Unlocked
	}
	rem := a.autoLockSeconds.Peek()
	a.trayMu.Lock()
	a.trayLang = lang
	a.trayUnlocked = unlocked
	a.trayRemSec = rem
	a.trayMu.Unlock()
}

func (a *App) traySnapshot() (lang i18n.Lang, unlocked bool, rem int) {
	a.trayMu.RLock()
	lang = a.trayLang
	unlocked = a.trayUnlocked
	rem = a.trayRemSec
	a.trayMu.RUnlock()
	if lang == "" {
		lang = i18n.LangEN
	}
	return lang, unlocked, rem
}

func (a *App) notifyTray() {
	a.syncTraySnapshot()
	if a.hooks.OnTrayRefresh != nil {
		a.hooks.OnTrayRefresh()
	}
}

// RefreshAll reloads non-sensitive vault status, profiles, key index, and audit entries.
func (a *App) RefreshAll() {
	if profs, err := a.svc.ListProfiles(); err == nil {
		a.profiles.Set(profs)
	}
	st, err := a.svc.Status()
	if err == nil && st != nil {
		a.status.Set(st)
		if st.Profile != nil {
			a.activeProfileID.Set(st.Profile.ID)
		} else {
			a.activeProfileID.Set("")
		}
		a.autoLockSeconds.Set(st.AutoLockRemaining)
		if st.Index != nil {
			a.keys.Set(st.Index.Keys)
			a.defaultSigningKey.Set(st.Index.DefaultSigningKey)
			if a.unlockUser.Peek() == "" && st.Index.Username != "" {
				a.unlockUser.Set(st.Index.Username)
			}
			if a.recoverUsername.Peek() == "" && st.Index.Username != "" {
				a.recoverUsername.Set(st.Index.Username)
			}
			curSel := a.selectedKeyFpr.Peek()
			found := false
			for _, k := range st.Index.Keys {
				if k.Fingerprint == curSel {
					found = true
					break
				}
			}
			if !found {
				if len(st.Index.Keys) > 0 {
					a.selectedKeyFpr.Set(st.Index.Keys[0].Fingerprint)
				} else {
					a.selectedKeyFpr.Set("")
				}
			}
			a.applySettingsSignals(st.Index.Settings)
		} else {
			a.keys.Set(nil)
			a.defaultSigningKey.Set("")
			a.selectedKeyFpr.Set("")
		}
		if st.Initialized {
			if aud, aErr := a.svc.ListAudit(200); aErr == nil {
				a.auditEntries.Set(aud.Events)
				a.auditMalformed.Set(aud.SkippedLines)
			}
		} else {
			a.auditEntries.Set(nil)
			a.auditMalformed.Set(0)
		}
	}
	a.syncAutoLockTimer()
	a.notifyTray()
}

func (a *App) applySettingsSignals(cfg vault.VaultSettings) {
	if cfg.AutoLockMinutes >= 0 {
		a.setAutoLockMin.Set(fmt.Sprintf("%d", cfg.AutoLockMinutes))
	}
	ttl := cfg.ClipboardClearSeconds
	if ttl <= 0 {
		ttl = 30
	}
	a.clipTTLSeconds.Set(ttl)
	a.setClipClearSec.Set(fmt.Sprintf("%d", ttl))
	a.closeToTray.Set(cfg.CloseToTray)
	a.setCloseToTray.Set(cfg.CloseToTray)
	a.setHighSecPerOp.Set(cfg.HighSecurityPerOp)
	a.setAllowHWRecovery.Set(!cfg.DisableHardwareRecovery)
	if cfg.Language != "" && !a.userLangOverride {
		l := i18n.Normalize(cfg.Language)
		a.localeBound = true
		if a.lang.Peek() != l {
			a.lang.Set(l)
			a.syncPaletteLocale(l)
			a.notifyTray()
		}
	}
}

func (a *App) syncAutoLockTimer() {
	a.ctxMu.Lock()
	if a.lockCancel != nil {
		a.lockCancel()
		a.lockCancel = nil
	}
	a.lockTickGen++
	a.lockTickSync = 0
	a.lockLastWall = time.Now()
	gen := a.lockTickGen
	c := a.uiCtx
	a.ctxMu.Unlock()

	st := a.status.Peek()
	if c == nil || st == nil || !st.Unlocked || st.AutoLockRemaining <= 0 {
		return
	}
	a.scheduleAutoLockTick(gen)
}

func (a *App) scheduleAutoLockTick(gen uint64) {
	a.ctxMu.Lock()
	c := a.uiCtx
	if c == nil || a.lockTickGen != gen {
		a.ctxMu.Unlock()
		return
	}
	a.ctxMu.Unlock()

	cancel := c.After(time.Second, func() {
		now := time.Now()
		a.ctxMu.Lock()
		if a.lockTickGen != gen {
			a.ctxMu.Unlock()
			return
		}
		a.lockCancel = nil
		a.lockTickSync++
		wallJump := !a.lockLastWall.IsZero() && now.Sub(a.lockLastWall) >= 5*time.Second
		a.lockLastWall = now
		needSync := wallJump || a.lockTickSync >= 30
		if needSync {
			a.lockTickSync = 0
		}
		a.ctxMu.Unlock()

		rem := a.autoLockSeconds.Peek() - 1
		if needSync || rem <= 1 {
			st, err := a.svc.Status()
			if err == nil && (st == nil || !st.Unlocked || (st.Index != nil && st.Index.Settings.AutoLockMinutes > 0 && st.AutoLockRemaining <= 0)) {
				a.LockNow()
				return
			}
			if err == nil && st != nil && st.AutoLockRemaining > 0 && st.AutoLockRemaining < rem {
				rem = st.AutoLockRemaining
			}
		}
		if rem <= 0 {
			a.LockNow()
			return
		}
		a.autoLockSeconds.Set(rem)
		a.notifyTray()
		a.scheduleAutoLockTick(gen)
	})

	a.ctxMu.Lock()
	if a.lockTickGen == gen {
		a.lockCancel = cancel
	} else if cancel != nil {
		cancel()
	}
	a.ctxMu.Unlock()
}

func (a *App) invalidateInFlightOps() {
	a.resolveFIDO2PIN("", hwunlock.ErrUserCanceled)
	a.opMu.Lock()
	a.opGen++
	cancel := a.opCancel
	a.opCancel = nil
	a.opMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

type pinPromptResult struct {
	pin string
	err error
}

// resolveFIDO2PIN delivers the user's PIN response (or cancellation error) to the
// waiting PromptFIDO2PIN caller, if any. Safe to call from any thread.
func (a *App) resolveFIDO2PIN(pin string, err error) {
	a.pinMu.Lock()
	ch := a.pinRespCh
	a.pinRespCh = nil
	a.pinMu.Unlock()

	if ch != nil {
		select {
		case ch <- pinPromptResult{pin: pin, err: err}:
		default:
		}
	}
}

// submitFIDO2PIN submits the current masked PIN input, scrubs it, resolves the waiting prompt,
// and closes the modal so synchronous dialog OnCleanup cannot race ahead with ErrUserCanceled.
// Must run on the UI main thread.
func (a *App) submitFIDO2PIN() {
	pin := a.fido2PINInput.Peek()
	if len(pin) == 0 {
		return
	}
	a.fido2PINInput.Set("")
	a.resolveFIDO2PIN(pin, nil)
	a.modalFIDO2PINOpen.Set(false)
}

// cancelFIDO2PIN cancels any pending FIDO2 PIN prompt, scrubs input, and closes the modal.
// Must run on the UI main thread.
func (a *App) cancelFIDO2PIN() {
	a.fido2PINInput.Set("")
	a.modalFIDO2PINOpen.Set(false)
	a.resolveFIDO2PIN("", hwunlock.ErrUserCanceled)
}

// PromptFIDO2PIN opens the masked FIDO2 ClientPIN dialog on the UI thread and waits
// for submission, cancellation, or context expiry without deadlocking the UI thread.
func (a *App) PromptFIDO2PIN(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	respCh := make(chan pinPromptResult, 1)
	a.pinMu.Lock()
	if a.pinRespCh != nil {
		a.pinMu.Unlock()
		return "", errors.New("another FIDO2 PIN prompt is already active")
	}
	a.pinRespCh = respCh
	a.pinMu.Unlock()

	a.postUI(func() {
		a.pinMu.Lock()
		active := a.pinRespCh == respCh
		a.pinMu.Unlock()
		if !active {
			return
		}
		a.fido2PINInput.Set("")
		a.modalFIDO2PINOpen.Set(true)
	})

	select {
	case res := <-respCh:
		return res.pin, res.err
	case <-ctx.Done():
		a.pinMu.Lock()
		stillActive := a.pinRespCh == respCh
		if stillActive {
			a.pinRespCh = nil
		}
		a.pinMu.Unlock()
		if stillActive {
			a.postUI(func() {
				a.fido2PINInput.Set("")
				a.modalFIDO2PINOpen.Set(false)
			})
		}
		return "", ctx.Err()
	}
}

func (a *App) isOpCurrent(gen uint64) bool {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	return a.opGen == gen
}

// scrubSensitiveUIState clears all in-memory UI plaintexts, passphrases, open modals, and owned clipboard.
func (a *App) scrubSensitiveUIState(keepOneTimeRecovery bool) {
	a.clip.ClearNowIfOwned()
	a.clip.Cancel()
	a.clip.SyncRemaining()

	a.busy.Set(false)
	a.busyLabel.Set("")
	a.opIntent.Set("")
	a.progress.Set(0)

	// Close all sensitive modals so their OnCleanup hooks also scrub local password signals.
	a.modalGenKeyOpen.Set(false)
	a.modalImportKeyOpen.Set(false)
	a.modalWKDOpen.Set(false)
	a.modalExportPrivOpen.Set(false)
	a.modalExportGitHubOpen.Set(false)
	a.clearExportGitHubSecrets()
	a.modalRotateSubMode.Set("")
	a.modalRevokeSubFpr.Set("")
	a.modalRemoveHWSlotID.Set("")
	a.cancelFIDO2PIN()
	a.modalChangePassOpen.Set(false)
	a.modalRotateTOTPOpen.Set(false)
	a.modalOfflineRecOpen.Set(false)
	a.modalProfileMode.Set("")
	a.modalProfileTargetID.Set("")
	a.modalProfileInitName.Set("")
	a.alertDeleteKeyOpen.Set(false)
	a.resetDeleteProfileState()

	// Scrub shared UI draft/secret signals.
	a.unlockPass.Set("")
	a.unlockShowPass.Set(false)
	a.unlockCode.Set("")
	a.unlockError.Set("")
	a.textInput.Set("")
	a.textOutput.Set("")
	a.textVerifyStatus.Set("")
	a.textVerifyKind.Set(verifyNone)
	a.textSymPass.Set("")
	a.textKeyPass.Set("")
	a.fileResultText.Set("")
	a.rpmKeyPass.Set("")
	a.rpmResults.Set(nil)
	a.repomdResult.Set("")
	a.aptKeyPass.Set("")
	a.aptBuildResult.Set("")
	a.aptVerifyResult.Set("")
	a.backupExportPass.Set("")
	a.backupExportTOTP.Set("")
	a.backupExportOffline.Set("")
	a.backupExportHWSlotID.Set("")
	a.backupRestorePass.Set("")
	a.backupRestoreTOTP.Set("")
	a.backupRestoreOffKey.Set("")
	a.backupRestoreNewPwd.Set("")
	a.backupRestoreNewPwd2.Set("")
	a.backupRestoreHWSlotID.Set("")
	a.backupInspectResult.Set(nil)
	a.backupInspectPath.Set("")
	a.backupInspectErr.Set("")
	a.backupExportWarnings.Set(nil)
	a.backupRestoreWarnings.Set(nil)
	a.restoreForceOverwrite.Set(false)
	a.backupStatusMsg.Set("")
	a.clearRecoverDrafts()
	a.wkdResult.Set(nil)
	a.clearPendingTOTP()
	a.autoLockSeconds.Set(0)

	if !keepOneTimeRecovery {
		a.modalInitOpen.Set(false)
		a.initResult.Set(nil)
		a.initQRBitmap.Set(nil)
		a.initResultAck.Set(false)
		a.modalMigrateOpen.Set(false)
		a.migrateResult.Set(nil)
		a.migrateQRBitmap.Set(nil)
		a.migrateResultAck.Set(false)
		a.modalRecoveryOutOpen.Set(false)
		a.clearRecoveryOutputSecrets()
	}
}

func (a *App) clearPendingTOTP() {
	if prev := a.pendingTOTP.Peek(); prev != nil {
		crypto.ZeroBytes(prev.QRPNG)
		prev.QRPNG = nil
		prev.Secret = ""
		prev.ProvisionURL = ""
	}
	a.pendingTOTP.Set(nil)
	a.pendingTOTPBitmap.Set(nil)
}

func (a *App) hasUnackedOneTimeCredentials() bool {
	if a.initResult.Peek() != nil && !a.initResultAck.Peek() {
		return true
	}
	if a.migrateResult.Peek() != nil && !a.migrateResultAck.Peek() {
		return true
	}
	if a.modalRecoveryOutOpen.Peek() && (a.recoveryOutTOTPSecret.Peek() != "" || a.recoveryOutOffline.Peek() != "" || len(a.recoveryOutCodes.Peek()) > 0) {
		return true
	}
	return false
}

// clearRecoveryOutputSecrets clears one-time recovery secrets and QR bitmap from UI signals.
func (a *App) clearRecoveryOutputSecrets() {
	a.recoveryOutTOTPSecret.Set("")
	a.recoveryOutTOTPURL.Set("")
	a.recoveryOutTOTPBitmap.Set(nil)
	a.recoveryOutCodes.Set(nil)
	a.recoveryOutOffline.Set("")
}

// clearRecoverDrafts scrubs all transient input fields in the unified recovery modal.
func (a *App) clearRecoverDrafts() {
	a.recoverCurPass.Set("")
	a.recoverCode.Set("")
	a.recoverOffKey.Set("")
	a.recoverNewPwd1.Set("")
	a.recoverNewPwd2.Set("")
	a.recoverFormErr.Set("")
}

// openRecoverModal opens the unified 3-mode recovery dialog, smartly defaulting to
// hardware Passkey recovery when available and allowed by policy.
func (a *App) openRecoverModal() {
	a.clearRecoverDrafts()
	st := a.status.Peek()
	if st != nil && st.Index != nil {
		a.recoverUsername.Set(st.Index.Username)
		hwSlots := hardwareRecoverySlots(st)
		if !st.Index.Settings.DisableHardwareRecovery && len(hwSlots) > 0 {
			a.recoverMode.Set("hardware")
			a.recoverHWSlotID.Set(hwSlots[0].SlotID)
		} else {
			a.recoverMode.Set("offline")
			a.recoverHWSlotID.Set("")
		}
	} else {
		a.recoverMode.Set("offline")
		a.recoverHWSlotID.Set("")
	}
	a.recoverHWAction.Set("reset_password")
	a.recoverHWResetTOTP.Set(true)
	a.recoverOffRotateKey.Set(true)
	a.recoverOffResetTOTP.Set(true)
	a.modalOfflineRecOpen.Set(true)
}

func hardwareRecoverySlots(st *app.Status) []vault.HardwareSlotSummary {
	if st == nil || st.Index == nil {
		return nil
	}
	var out []vault.HardwareSlotSummary
	for _, sl := range st.Index.HardwareSlots {
		if sl.TrustTier == hwunlock.TrustTierHardware {
			out = append(out, sl)
		}
	}
	return out
}

func hardwareSlotsFromInspect(info *backup.InspectResult) []vault.HardwareSlotSummary {
	if info == nil {
		return nil
	}
	var out []vault.HardwareSlotSummary
	for _, sl := range info.HardwareSlots {
		if sl.TrustTier == hwunlock.TrustTierHardware {
			out = append(out, sl)
		}
	}
	return out
}

// clearExportGitHubSecrets overwrites owned mutable secret byte buffers (KeyArmoredBytes,
// EnvFileBytes) in place via Zeroize() and drops Go string references / passphrase drafts
// for GC reclamation.
func (a *App) clearExportGitHubSecrets() {
	if prev := a.modalExportGitHubResult.Peek(); prev != nil {
		prev.Zeroize()
	}
	a.modalExportGitHubResult.Set(nil)
	a.ghExportShowSecret.Set(false)
	a.ghExportCustomPass1.Set("")
	a.ghExportCustomPass2.Set("")
	a.ghExportKeyPass.Set("")
	a.ghExportFormErr.Set("")
	a.ghExportAutoPass.Set(true)
	a.ghExportSubkeyID.Set("")
	a.ghExportRepoSlug.Set("")
	a.ghExportEncoding.Set(string(app.GitHubEncodingArmor))
}

// openExportGitHubModal resets transient secret state and opens the GitHub Secrets export dialog.
func (a *App) openExportGitHubModal() {
	a.clearExportGitHubSecrets()
	a.ghExportRepoSlug.Set("")
	a.ghExportScope.Set("signing")
	a.ghExportTemplate.Set(string(app.GitHubTemplateFileSign))
	a.ghExportDelivery.Set(string(app.GitHubDeliveryEnv))
	a.ghExportEncoding.Set(string(app.GitHubEncodingArmor))
	a.ghExportSnippetTab.Set("yaml")
	a.modalExportGitHubOpen.Set(true)
}

// LockNow immediately invalidates in-flight async work, locks the vault, zeros RAM rootKey,
// closes open modals, clears owned concealed clipboard, and scrubs all sensitive UI buffers.
// Must run on the UI main thread.
func (a *App) LockNow() {
	a.pendingScrub.Store(false)
	a.invalidateInFlightOps()
	a.svc.Lock()
	if a.hasUnackedOneTimeCredentials() {
		a.pendingCredentialsLostWarn.Set(true)
	}
	a.scrubSensitiveUIState(false)
	a.RefreshAll()
	a.route.Set("overview")
	a.toastInfo(a.t("common.vault_locked_msg"))
}

// LockNowSafe can be invoked from OS power/tray/quit callbacks on any thread: it immediately
// marks UI state for scrubbing, zeros backend rootKey + owned clipboard synchronously,
// then posts full UI scrubbing onto the main thread.
func (a *App) LockNowSafe() {
	a.pendingScrub.Store(true)
	a.invalidateInFlightOps()
	a.svc.Lock()
	a.clip.ClearNowIfOwnedAsync()
	a.postUI(func() {
		a.FlushPendingScrub()
	})
}

// FlushPendingScrub synchronously scrubs all UI plaintexts if LockNowSafe ran while
// the UI event loop was paused (e.g., OS sleep/suspend). Must run on the UI main thread.
func (a *App) FlushPendingScrub() {
	if !a.pendingScrub.Swap(false) {
		return
	}
	if a.hasUnackedOneTimeCredentials() {
		a.pendingCredentialsLostWarn.Set(true)
	}
	a.scrubSensitiveUIState(false)
	a.RefreshAll()
	a.route.Set("overview")
}

// FlushPendingScrubSafe posts FlushPendingScrub onto the UI thread (safe from OS callbacks).
func (a *App) FlushPendingScrubSafe() {
	if !a.pendingScrub.Load() {
		return
	}
	a.postUI(func() {
		a.FlushPendingScrub()
	})
}

// activeProfileInfo returns the ID and display name of the currently active profile,
// or empty strings when no profile is active.
func (a *App) activeProfileInfo() (id, name string) {
	id = a.activeProfileID.Peek()
	if p := a.profiles.Peek(); p != nil && id != "" {
		for _, item := range p.Profiles {
			if item.ID == id {
				return item.ID, item.Name
			}
		}
	}
	if st := a.status.Peek(); st != nil && st.Profile != nil {
		return st.Profile.ID, st.Profile.Name
	}
	return "", ""
}

func (a *App) openCreateProfileModal() {
	a.modalProfileTargetID.Set("")
	a.modalProfileInitName.Set("")
	a.modalProfileMode.Set("create")
}

func (a *App) openRenameProfileModal(id, currentName string) {
	a.modalProfileTargetID.Set(id)
	a.modalProfileInitName.Set(currentName)
	a.modalProfileMode.Set("rename")
}

func (a *App) resetDeleteProfileState() {
	a.alertDeleteProfOpen.Set(false)
	a.alertDeleteProfID.Set("")
	a.alertDeleteProfName.Set("")
	a.alertDeleteProfInit.Set(false)
	a.alertDeleteProfHighSec.Set(false)
	a.alertDeleteProfHasHW.Set(false)
	a.alertDeleteProfUseHW.Set(false)
	a.alertDeleteProfCorrupt.Set(false)
	a.alertDeleteProfCorruptReason.Set("")
	a.alertDeleteProfIsLast.Set(false)
	a.alertDeleteProfConfirmName.Set("")
	a.alertDeleteProfPass.Set("")
}

func (a *App) openDeleteProfileModal(id, name string) {
	policy, err := a.svc.InspectProfileDeletePolicy(id)
	if err != nil {
		a.toastError(err)
		return
	}
	targetID := policy.ProfileID
	if targetID == "" {
		targetID = id
	}
	targetName := policy.ProfileName
	if targetName == "" {
		targetName = name
	}
	a.alertDeleteProfPass.Set("")
	a.alertDeleteProfConfirmName.Set("")
	a.alertDeleteProfID.Set(targetID)
	a.alertDeleteProfName.Set(targetName)
	a.alertDeleteProfInit.Set(policy.Initialized)
	a.alertDeleteProfHighSec.Set(policy.HighSecurityPerOp)
	a.alertDeleteProfHasHW.Set(policy.HasHardwareSlots)
	a.alertDeleteProfUseHW.Set(policy.HighSecurityPerOp)
	a.alertDeleteProfCorrupt.Set(policy.Corrupted)
	a.alertDeleteProfCorruptReason.Set(policy.CorruptReason)
	a.alertDeleteProfIsLast.Set(policy.IsLastProfile)
	a.alertDeleteProfOpen.Set(true)
}

func shortProfileID(id string) string {
	trimmed := strings.TrimSpace(id)
	runes := []rune(trimmed)
	if len(runes) > 8 {
		return string(runes[:8]) + "…"
	}
	return trimmed
}

// SwitchProfile safely switches active vault profiles with full session invalidation,
// in-flight op cancellation, sensitive UI scrubbing, and clipboard clearing.
func (a *App) SwitchProfile(profileID string) error {
	if strings.TrimSpace(profileID) == "" {
		return errors.New("profile ID is required")
	}
	if a.busy.Peek() {
		return errors.New("cannot switch profile while an operation is in progress")
	}
	a.invalidateInFlightOps()
	if err := a.svc.SelectProfile(profileID); err != nil {
		a.RefreshAll()
		return err
	}
	a.scrubSensitiveUIState(false)
	a.unlockUser.Set("")
	a.RefreshAll()
	a.route.Set("overview")
	return nil
}

// CopyConcealed writes sensitive text via SecureClipboard with configured TTL and displays a toast.
func (a *App) CopyConcealed(text string) {
	if text == "" {
		return
	}
	ttl := a.clipTTLSeconds.Peek()
	if ttl <= 0 {
		ttl = 30
	}
	if err := a.clip.CopySensitive(text, ttl); err != nil {
		a.toastError(err)
		return
	}
	a.toastInfo(a.tf("common.copied_concealed", ttl))
}

// runAsync executes heavy crypto/IO work off the UI main thread, passing a generation-guarded
// post helper so stale results arriving after LockNow() or SwitchProfile() can NEVER re-populate UI fields.
// Returns true if the task was launched, or false if skipped because another operation is busy.
func (a *App) runAsync(labelKey string, work func(ctx context.Context, post func(func())) error, onDone func(err error)) bool {
	if a.busy.Peek() {
		return false
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.opMu.Lock()
	a.opGen++
	gen := a.opGen
	a.opCancel = cancel
	a.opMu.Unlock()

	a.busy.Set(true)
	a.busyLabel.Set(a.t(labelKey))
	a.progress.Set(0)

	postIfCurrent := func(fn func()) {
		if ctx.Err() != nil || !a.isOpCurrent(gen) {
			return
		}
		if a.hooks.SyncAsyncForTest {
			if a.isOpCurrent(gen) {
				fn()
			}
			return
		}
		a.postUI(func() {
			if ctx.Err() != nil || !a.isOpCurrent(gen) {
				return
			}
			fn()
		})
	}

	finish := func(err error) {
		cancel()
		a.opMu.Lock()
		current := a.opGen == gen
		if current {
			a.opCancel = nil
		}
		a.opMu.Unlock()

		// CRITICAL: drop stale completion callbacks if LockNow() or SwitchProfile() ran in the meantime!
		if !current {
			return
		}

		a.busy.Set(false)
		a.busyLabel.Set("")
		a.opIntent.Set("")
		a.RefreshAll()
		if onDone != nil {
			onDone(err)
		} else if err != nil {
			a.toastError(err)
		}
	}

	if a.hooks.SyncAsyncForTest {
		err := work(ctx, postIfCurrent)
		finish(err)
		return true
	}

	go func() {
		err := work(ctx, postIfCurrent)
		a.postUI(func() { finish(err) })
	}()
	return true
}

// openFileDialog invokes the platform open dialog off the UI thread and posts the selected paths back.
func (a *App) openFileDialog(opts mygo.OpenDialogOptions, onPicked func([]string)) {
	if a.hooks.OpenDialog == nil {
		a.toastInfo(a.t("common.no_dialog_support"))
		return
	}
	a.opMu.Lock()
	gen := a.opGen
	a.opMu.Unlock()
	go func() {
		paths, err := a.hooks.OpenDialog(opts)
		a.postUI(func() {
			if !a.isOpCurrent(gen) {
				return
			}
			if err != nil {
				a.toastError(err)
				return
			}
			if len(paths) > 0 && onPicked != nil {
				onPicked(paths)
			}
		})
	}()
}

// saveFileDialog invokes the platform save dialog off the UI thread and posts the chosen path back.
func (a *App) saveFileDialog(opts mygo.SaveDialogOptions, onPicked func(string)) {
	if a.hooks.SaveDialog == nil {
		a.toastInfo(a.t("common.no_dialog_support"))
		return
	}
	a.opMu.Lock()
	gen := a.opGen
	a.opMu.Unlock()
	go func() {
		path, err := a.hooks.SaveDialog(opts)
		a.postUI(func() {
			if !a.isOpCurrent(gen) {
				return
			}
			if err != nil {
				a.toastError(err)
				return
			}
			if strings.TrimSpace(path) != "" && onPicked != nil {
				onPicked(path)
			}
		})
	}()
}

func (a *App) parseIntInRange(raw, labelKey string, minVal, maxVal int) (int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, fmt.Errorf("%s", a.tf("common.invalid_number", a.t(labelKey), minVal, maxVal))
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < minVal || n > maxVal {
		return 0, fmt.Errorf("%s", a.tf("common.invalid_number", a.t(labelKey), minVal, maxVal))
	}
	return n, nil
}

// formatFingerprint formats 64-char OpenPGP v6 fingerprints as 2 lines of 8x4 hex groups
// and 40-char OpenPGP v4 fingerprints as 1 line of 10x4 hex groups.
func formatFingerprint(fpr string) string {
	s := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(fpr), " ", ""))
	if len(s) < 8 {
		return s
	}
	var parts []string
	for i := 0; i < len(s); i += 4 {
		end := min(i+4, len(s))
		parts = append(parts, s[i:end])
	}
	if len(s) == 64 && len(parts) == 16 {
		return strings.Join(parts[:8], " ") + "\n" + strings.Join(parts[8:], " ")
	}
	return strings.Join(parts, " ")
}

func shortKeyID(fpr string) string {
	s := strings.ToUpper(strings.TrimSpace(fpr))
	if len(s) == 64 {
		// RFC 9580 §5.5.4: v6 Key ID is the leftmost 64 bits (16 hex chars).
		return s[:16]
	}
	if len(s) > 16 {
		return s[len(s)-16:]
	}
	return s
}

func effectiveKeyVersion(k pgp.KeySummary) int {
	if k.KeyVersion == 6 || len(strings.TrimSpace(k.Fingerprint)) == 64 {
		return 6
	}
	return 4
}

func effectiveSubkeyVersion(sk pgp.SubkeySummary) int {
	if sk.KeyVersion == 6 || len(strings.TrimSpace(sk.Fingerprint)) == 64 {
		return 6
	}
	return 4
}

func isKeyV6OrPQC(k pgp.KeySummary) bool {
	return effectiveKeyVersion(k) == 6 || k.PostQuantum
}

func keyDisplayID(k pgp.KeySummary) string {
	if id := strings.ToUpper(strings.TrimSpace(k.KeyID)); id != "" {
		return id
	}
	return shortKeyID(k.Fingerprint)
}

func subkeyDisplayID(sk pgp.SubkeySummary) string {
	if id := strings.ToUpper(strings.TrimSpace(sk.KeyID)); id != "" {
		return id
	}
	return shortKeyID(sk.Fingerprint)
}

func (a *App) keyIDForFingerprint(fpr string) string {
	for _, k := range a.keys.Get() {
		if strings.EqualFold(k.Fingerprint, fpr) {
			return keyDisplayID(k)
		}
	}
	return shortKeyID(fpr)
}

func presetLabelKey(preset string) string {
	switch preset {
	case string(pgp.PresetEd25519):
		return "modal.genkey.preset.ed25519"
	case string(pgp.PresetRSA3072):
		return "modal.genkey.preset.rsa3072"
	case string(pgp.PresetRSA4096):
		return "modal.genkey.preset.rsa4096"
	case string(pgp.PresetPQCHybrid):
		return "modal.genkey.preset.pqc_hybrid"
	case string(pgp.PresetPQCHigh):
		return "modal.genkey.preset.pqc_high"
	default:
		return preset
	}
}

func rotatePresetOptionsForKey(k *pgp.KeySummary) (options []string, initial string) {
	if k != nil && effectiveKeyVersion(*k) == 6 {
		opts := []string{string(pgp.PresetPQCHybrid), string(pgp.PresetPQCHigh)}
		init := string(pgp.PresetPQCHybrid)
		if strings.Contains(strings.ToLower(k.Algorithm), "87") {
			init = string(pgp.PresetPQCHigh)
		}
		return opts, init
	}
	return []string{string(pgp.PresetEd25519), string(pgp.PresetRSA3072), string(pgp.PresetRSA4096)}, string(pgp.PresetEd25519)
}

func countExpiringKeys(keys []pgp.KeySummary) int {
	n := 0
	for _, k := range keys {
		if k.Status == "expired" || k.ExpiringSoon {
			n++
			continue
		}
		for _, sub := range k.Subkeys {
			if sub.Status != "revoked" && (sub.Status == "expired" || sub.ExpiringSoon) {
				n++
				break
			}
		}
	}
	return n
}

func formatRPMVerifyLine(path string, vr *rpm.VerifyResult) string {
	var sigParts []string
	for _, sd := range vr.Signatures {
		sigParts = append(sigParts, fmt.Sprintf("%s=%s(%s)", sd.Tag, sd.Status, shortKeyID(sd.SignerFingerprint)))
	}
	return fmt.Sprintf("[%s] %s (%s-%s-%s.%s) | Sigs: %s",
		vr.OverallStatus, path, vr.Package.Name, vr.Package.Version, vr.Package.Release, vr.Package.Arch,
		strings.Join(sigParts, ", "))
}
