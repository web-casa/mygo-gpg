package ui

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"runtime"
	"sync"

	"github.com/egoist/mygo"
	"github.com/web-casa/mygo-gpg/internal/i18n"
)

// BuildTrayIconPNG renders a crisp 32x32 shield-with-keyhole tray icon PNG without external assets.
// On macOS it renders monochrome black-on-transparent so AppKit tints it automatically as a template icon.
func BuildTrayIconPNG() []byte {
	const sz = 32
	img := image.NewNRGBA(image.Rect(0, 0, sz, sz))
	ink := color.NRGBA{R: 59, G: 130, B: 246, A: 255}
	if runtime.GOOS == "darwin" {
		ink = color.NRGBA{R: 0, G: 0, B: 0, A: 255}
	}
	clear := color.NRGBA{0, 0, 0, 0}

	for y := 3; y <= 28; y++ {
		var halfW int
		switch {
		case y < 18:
			halfW = 10
		default:
			halfW = max(1, 10-(y-17))
		}
		x0 := 16 - halfW
		x1 := 16 + halfW
		for x := x0; x < x1; x++ {
			img.SetNRGBA(x, y, ink)
		}
	}
	draw.Draw(img, image.Rect(13, 10, 19, 16), image.NewUniform(clear), image.Point{}, draw.Src)
	draw.Draw(img, image.Rect(14, 15, 18, 22), image.NewUniform(clear), image.Point{}, draw.Src)

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// TrayController wraps a native mygo.Tray with mutex-guarded lifecycle, localized menu, and countdown tooltip.
type TrayController struct {
	mu   sync.Mutex
	tray *mygo.Tray
	app  *App
	win  *mygo.Window
}

// NewTrayController creates the system tray icon and wires menu + click handlers.
func NewTrayController(app *App, win *mygo.Window) (*TrayController, error) {
	tray, err := mygo.NewTray(mygo.TrayOptions{
		Icon:           BuildTrayIconPNG(),
		IconIsTemplate: runtime.GOOS == "darwin",
		ToolTip:        i18n.T(app.lang.Peek(), "tray.tooltip.locked"),
	})
	if err != nil {
		return nil, err
	}
	tc := &TrayController{tray: tray, app: app, win: win}
	tc.Refresh()

	if runtime.GOOS == "linux" {
		tray.OnClick(tc.showMain)
	} else {
		tray.OnClick(tc.showMain)
		tray.OnRightClick(func() {
			tc.mu.Lock()
			t := tc.tray
			tc.mu.Unlock()
			if t == nil {
				return
			}
			t.SetMenu(tc.buildMenu())
			defer t.SetMenu(nil)
			t.PopUpMenu()
		})
	}
	return tc, nil
}

// Active reports whether the native tray icon is currently live.
func (tc *TrayController) Active() bool {
	if tc == nil {
		return false
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.tray != nil
}

func (tc *TrayController) showMain() {
	if tc.win == nil {
		return
	}
	tc.win.Show()
	tc.win.Focus()
}

func (tc *TrayController) buildMenu() *mygo.Menu {
	lang := tc.app.lang.Peek()
	unlocked := false
	if st := tc.app.status.Peek(); st != nil {
		unlocked = st.Unlocked
	}
	return mygo.NewMenu([]*mygo.MenuItem{
		{
			Label: i18n.T(lang, "tray.show"),
			Click: func(*mygo.MenuItem, *mygo.Window) { tc.showMain() },
		},
		{
			Label: i18n.T(lang, "tray.quick_crypto"),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				tc.app.postUI(func() {
					tc.app.route.Set("crypto")
				})
				tc.showMain()
			},
		},
		{
			Label:    i18n.T(lang, "tray.lock"),
			Disabled: !unlocked,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				tc.app.LockNowSafe()
			},
		},
		mygo.Separator(),
		{
			Label: i18n.T(lang, "tray.quit"),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				tc.app.LockNowSafe()
				mygo.App.Quit()
			},
		},
	})
}

// Refresh updates the tray tooltip and (on Linux) its persistent menu.
func (tc *TrayController) Refresh() {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	t := tc.tray
	tc.mu.Unlock()
	if t == nil {
		return
	}
	lang := tc.app.lang.Peek()
	st := tc.app.status.Peek()
	var tip string
	if st == nil || !st.Unlocked {
		tip = i18n.T(lang, "tray.tooltip.locked")
	} else if rem := tc.app.autoLockSeconds.Peek(); rem > 0 {
		tip = i18n.Tf(lang, "tray.tooltip.countdown", formatMMSS(rem))
	} else {
		tip = i18n.T(lang, "tray.tooltip.unlocked")
	}
	t.SetToolTip(tip)
	if runtime.GOOS == "linux" {
		t.SetMenu(tc.buildMenu())
	}
}

// Destroy releases the native tray icon on application shutdown.
func (tc *TrayController) Destroy() {
	if tc == nil {
		return
	}
	tc.mu.Lock()
	t := tc.tray
	tc.tray = nil
	tc.mu.Unlock()
	if t != nil {
		t.Destroy()
	}
}

func formatMMSS(totalSec int) string {
	if totalSec < 0 {
		totalSec = 0
	}
	m := totalSec / 60
	sec := totalSec % 60
	return fmt.Sprintf("%02d:%02d", m, sec)
}
