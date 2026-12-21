package ui

import (
	"time"

	s "github.com/egoist/mygo/style"
	mui "github.com/egoist/mygo/ui"
)

const (
	sidebarWidth   = 244
	titleBarHeight = 52
)

type pillTone int

const (
	toneMuted pillTone = iota
	toneAccent
	toneSuccess
	toneWarning
	toneDanger
)

// Semantic Light/Dark palette tokens inspired by 1Password & native macOS vibrancy.
var (
	colorSuccessBg   = s.LightDark(s.Hex("#e7f7ee"), s.Hex("#143322"))
	colorSuccessFg   = s.LightDark(s.Hex("#116a3d"), s.Hex("#4ade80"))
	colorWarningBg   = s.LightDark(s.Hex("#fef4dc"), s.Hex("#3a2a0d"))
	colorWarningFg   = s.LightDark(s.Hex("#9a5b00"), s.Hex("#fbbf24"))
	colorDangerBg    = s.LightDark(s.Hex("#fdeaea"), s.Hex("#3d1619"))
	colorDangerFg    = s.LightDark(s.Hex("#b91c1c"), s.Hex("#f87171"))
	colorAccentBg    = s.LightDark(s.Hex("#e8f0fe"), s.Hex("#172845"))
	colorAccentFg    = s.LightDark(s.Hex("#1a56db"), s.Hex("#60a5fa"))
	colorCardBg      = s.LightDark(s.Hex("#ffffff"), s.Hex("#1c1d22"))
	colorPaneBg      = s.LightDark(s.Hex("#f6f7f9"), s.Hex("#131418"))
	colorSidebarFall = s.LightDark(s.Hex("#eceef2"), s.Hex("#191a1f"))
	colorMonoBg      = s.LightDark(s.Hex("#f1f3f7"), s.Hex("#111216"))
	colorDropBg      = s.LightDark(s.Hex("#f8fafc"), s.Hex("#181a20"))
	colorDropHotBg   = s.LightDark(s.Hex("#edf4ff"), s.Hex("#1a263b"))
	colorCardShadow  = s.LightDark(s.RGBA(15, 23, 42, 0.06), s.RGBA(0, 0, 0, 0.35))
)

var (
	stRootRow = s.Of(s.Direction(s.Horizontal), s.Width(s.Fill), s.Height(s.Fill), s.Align(s.Stretch))
	stSlide   = &mui.Transition{Animation: mui.Animation{Duration: 220 * time.Millisecond}, Size: true, Pose: true}
	stSideClip = s.Of(
		s.Direction(s.Horizontal), s.Width(sidebarWidth), s.NoShrink(true),
		s.Align(s.Stretch), s.Overflow(s.Clip), mui.Animate(stSlide),
	)
	stSideClipHidden = s.Of(stSideClip, s.Width(0))
	stSideBody       = s.Of(s.Width(sidebarWidth), s.NoShrink(true), mui.Animate(stSlide))
	stSideHidden     = s.X(-sidebarWidth)
	stDividerV       = s.Of(s.Width(1), s.Background(s.Palette.Border))
	stSidebarToggle  = s.Of(
		s.Position(s.Absolute), s.Top((titleBarHeight-28)/2),
		s.Width(30), s.Height(28), s.Radius(6),
		s.Align(s.Center), s.Justify(s.Center), s.TextColor(s.Palette.TextMuted),
		s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
	)
	stHeaderRow = s.Of(
		s.Direction(s.Horizontal), s.Height(titleBarHeight), s.NoShrink(true),
		s.Align(s.Center), s.Gap(10),
	)
	stPageScroll = s.Of(s.Grow(1), s.MinWidth(0), s.MinHeight(0))
	stPageBody   = s.Of(s.Padding(22, 26), s.Gap(18), s.Width(s.Fill))
	stCard       = s.Of(
		s.Padding(18, 20), s.Gap(12), s.Radius(12),
		s.Background(colorCardBg),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Shadow(s.BoxShadow{Y: 1, Blur: 4, Color: colorCardShadow}),
	)
	stSubCard = s.Of(
		s.Padding(12, 14), s.Gap(8), s.Radius(10),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
	)
	stBannerWarning = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(10),
		s.Padding(12, 14), s.Radius(10),
		s.Background(colorWarningBg), s.TextColor(colorWarningFg),
		s.BorderWidth(1), s.BorderColor(colorWarningFg),
	)
	stBannerDanger = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(10),
		s.Padding(12, 14), s.Radius(10),
		s.Background(colorDangerBg), s.TextColor(colorDangerFg),
		s.BorderWidth(1), s.BorderColor(colorDangerFg),
	)
	stBannerSuccess = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(10),
		s.Padding(12, 14), s.Radius(10),
		s.Background(colorSuccessBg), s.TextColor(colorSuccessFg),
		s.BorderWidth(1), s.BorderColor(colorSuccessFg),
	)
	stBannerAccent = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(10),
		s.Padding(12, 14), s.Radius(10),
		s.Background(colorAccentBg), s.TextColor(colorAccentFg),
		s.BorderWidth(1), s.BorderColor(colorAccentFg),
	)
	stMonoBlock = s.Of(
		s.Font("monospace"), s.FontSize(12), s.Padding(10, 12), s.Radius(8),
		s.Background(colorMonoBg), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
	)
	stTitleXL = s.Of(s.FontSize(22), s.FontWeight(s.Bold))
	stTitleLG = s.Of(s.FontSize(17), s.FontWeight(s.Semibold))
	stTitleMD = s.Of(s.FontSize(14), s.FontWeight(s.Semibold))
	stLabel   = s.Of(s.FontSize(12), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted))
	stMuted   = s.Of(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
	stSmall   = s.Of(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
	stIcon16  = s.Of(s.Width(16), s.Height(16), s.NoShrink(true))
	stIcon18  = s.Of(s.Width(18), s.Height(18), s.NoShrink(true))
	stIcon24  = s.Of(s.Width(24), s.Height(24), s.NoShrink(true))

	stDangerBtn = s.Of(
		s.Background(colorDangerBg), s.TextColor(colorDangerFg),
		s.BorderWidth(1), s.BorderColor(colorDangerFg),
		s.Hover(s.Background(s.Palette.Danger), s.TextColor(s.Palette.AccentText)),
	)
	stDropZone = s.Of(
		s.Align(s.Center), s.Justify(s.Center), s.Gap(8),
		s.Padding(22, 20), s.Radius(12),
		s.Background(colorDropBg),
		s.BorderWidth(1.5), s.BorderStyle(s.Dashed), s.BorderColor(s.Palette.BorderStrong),
	)
	stDropZoneHot = s.Of(
		stDropZone,
		s.Background(colorDropHotBg),
		s.BorderWidth(2), s.BorderColor(s.Palette.Accent),
	)
	stTabList = s.Of(
		s.Direction(s.Horizontal), s.Gap(4), s.Padding(3), s.Radius(8),
		s.Background(s.Palette.Surface), s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.NoShrink(true),
	)
	stTabItem = s.Of(
		s.Direction(s.Horizontal), s.Align(s.Center), s.Gap(6),
		s.Padding(6, 14), s.Radius(6), s.NoShrink(true),
		s.FontSize(13), s.FontWeight(s.Medium), s.TextColor(s.Palette.TextMuted),
		s.Hover(s.TextColor(s.Palette.Text)),
		s.Checked(
			s.Background(colorCardBg), s.TextColor(s.Palette.Text), s.FontWeight(s.Semibold),
			s.Shadow(s.BoxShadow{Y: 1, Blur: 2, Color: colorCardShadow}),
		),
	)
)

func pillStyle(tone pillTone) s.Attr {
	base := s.Of(s.Padding(3, 9), s.Radius(999), s.FontSize(11), s.FontWeight(s.Semibold), s.NoWrap(true), s.NoShrink(true))
	switch tone {
	case toneAccent:
		return s.Of(base, s.Background(colorAccentBg), s.TextColor(colorAccentFg))
	case toneSuccess:
		return s.Of(base, s.Background(colorSuccessBg), s.TextColor(colorSuccessFg))
	case toneWarning:
		return s.Of(base, s.Background(colorWarningBg), s.TextColor(colorWarningFg))
	case toneDanger:
		return s.Of(base, s.Background(colorDangerBg), s.TextColor(colorDangerFg))
	default:
		return s.Of(base, s.Background(s.Palette.Surface), s.TextColor(s.Palette.TextMuted))
	}
}

func uiCard(children func()) mui.Element {
	return mui.Column().Style(stCard).Children(children)
}

func uiPill(label any, tone pillTone) mui.Element {
	switch v := label.(type) {
	case string:
		return mui.Badge(v).Style(pillStyle(tone))
	case func() string:
		return mui.Badge(v).Style(pillStyle(tone))
	default:
		return mui.Badge("").Style(pillStyle(tone))
	}
}

func uiFormField(labelFn func() string, fieldFn func()) {
	mui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
		mui.Text(labelFn).Style(stLabel)
		fieldFn()
	})
}

func uiCheckboxRow(sig *mui.Signal[bool], labelFn func() string) {
	mui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
		mui.Checkbox(sig, "").Label(labelFn)
		mui.Text(labelFn).Style(s.FontSize(13)).OnClick(func() {
			sig.Set(!sig.Peek())
		})
	})
}

func uiSwitchRow(sig *mui.Signal[bool], titleFn, descFn func() string) {
	mui.Row().Style(s.Gap(12), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
		mui.Column().Style(s.Grow(1), s.Gap(2)).Children(func() {
			mui.Text(titleFn).Style(s.FontSize(13), s.FontWeight(s.Medium))
			if descFn != nil {
				mui.Text(descFn).Style(stMuted)
			}
		})
		mui.Switch(sig, "").Label(titleFn)
	})
}

func (a *App) uiTabs(selected *mui.Signal[int], labelKeys ...string) {
	tabs := mui.TabsBase(selected)
	tabs.List.Style(stTabList).Children(func() {
		for _, k := range labelKeys {
			key := k
			tabs.Tab().Label(a.tr(key)).Style(stTabItem).Children(func() {
				mui.Text(a.tr(key))
			})
		}
	})
}

func uiDropZone(over *mui.Signal[bool], icon *mui.SVG, titleFn, hintFn func() string, onDrop func([]string)) mui.Element {
	return mui.Column().
		Style(s.Dynamic(func() s.Attr {
			if over.Get() {
				return stDropZoneHot
			}
			return stDropZone
		})).
		OnFileDragOver(over.Set).
		OnFileDrop(func(files []string) {
			over.Set(false)
			if len(files) > 0 && onDrop != nil {
				onDrop(files)
			}
		}).
		Children(func() {
			if icon != nil {
				mui.Icon(icon).Style(stIcon24, s.TextColor(s.Palette.Accent))
			}
			mui.Text(titleFn).Style(stTitleMD)
			mui.Text(hintFn).Style(stMuted)
		})
}
