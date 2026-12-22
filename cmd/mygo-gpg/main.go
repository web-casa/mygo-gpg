package main

import (
	"flag"
	"log"
	"os"

	"github.com/egoist/mygo"
	mui "github.com/egoist/mygo/ui"
	"github.com/web-casa/mygo-gpg/internal/app"
	"github.com/web-casa/mygo-gpg/internal/hwunlock"
	appUI "github.com/web-casa/mygo-gpg/internal/ui"
)

func main() {
	dataDir := flag.String("data-dir", os.Getenv("MYGO_GPG_DATA_DIR"), "Override vault data directory")
	profile := flag.String("vault", os.Getenv("MYGO_GPG_VAULT"), "Initial vault profile ID or name")
	flag.Parse()

	svc, err := app.NewService(*dataDir, hwunlock.DefaultRegistry())
	if err != nil {
		log.Fatalf("initialize vault service: %v", err)
	}
	if *profile != "" {
		// Fail-closed: never silently fall back to the default vault when the user asked for a specific profile.
		if err := svc.SelectProfile(*profile); err != nil {
			log.Fatalf("select profile %q: %v", *profile, err)
		}
	}

	controller := appUI.NewApp(svc, appUI.DefaultPlatformHooks())

	var (
		mainWin *mygo.Window
		tray    *appUI.TrayController
	)

	mygo.App.SetName("mygo-gpg")
	mygo.App.WhenReady(func() {
		mainWin = mygo.NewWindow(mygo.WindowOptions{
			Title:          "mygo-gpg",
			Width:          1180,
			Height:         760,
			MinWidth:       920,
			MinHeight:      620,
			TitleBarStyle:  mygo.TitleBarHiddenInset,
			TitleBarHeight: 52,
			Transparent:    true,
			Vibrancy:       mygo.VibrancySidebar,
			StateKey:       "mygo-gpg-main",
			Content:        mui.View(controller.Render),
		})

		// System tray menu with lock status, countdown tooltip, and quick actions.
		var trayErr error
		tray, trayErr = appUI.NewTrayController(controller, mainWin)
		if trayErr != nil {
			log.Printf("system tray unavailable (close-to-tray disabled): %v", trayErr)
			tray = nil
		} else {
			controller.SetTrayRefreshHook(tray.Refresh)
		}

		// Close-to-tray ONLY when a real tray icon is alive so the user is never stranded without a reopen path.
		mainWin.OnClose(func(e *mygo.CloseEvent) {
			if !e.Quitting && tray != nil && tray.Active() && controller.CloseToTrayEnabled() {
				e.PreventDefault()
				mainWin.Hide()
			}
		})

		// Re-show window when Dock icon is clicked on macOS.
		mygo.App.OnActivate(func(_ bool) {
			controller.FlushPendingScrubSafe()
			if mainWin != nil {
				mainWin.Show()
				mainWin.Focus()
			}
		})

		// Automatic zeroization & locking on OS sleep / screen lock.
		mygo.Power.OnSuspend(func() { controller.LockNowSafe() })
		mygo.Power.OnLockScreen(func() { controller.LockNowSafe() })
	})

	mygo.App.OnWillQuit(func(*mygo.QuitEvent) {
		controller.LockNowSafe()
		if tray != nil {
			tray.Destroy()
		}
	})

	if err := mygo.App.Run(); err != nil {
		log.Fatalf("mygo run: %v", err)
	}
}
