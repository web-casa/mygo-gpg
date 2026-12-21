//go:build ignore

// generate.go deterministically renders the mygo-gpg brand application icon
// and packages it for macOS (.icns), Windows (.ico + amd64/arm64 COFF .syso),
// and Linux (256x256 PNG).
//
// Usage (from repo root):
//
//	go run packaging/icons/generate.go
package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

const (
	renderSize = 2048 // 2x supersampled master (sharp + fast); final sub-sizes use area averaging
)

// Exact vector coordinates in normalized icon space [-0.5, 0.5] x [-0.5, 0.5],
// where (0, 0) is the center and +y points downward.

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func lerp(a, b, t float64) float64 {
	return a + (b-a)*t
}

func smoothstep(edge0, edge1, x float64) float64 {
	t := clamp01((x - edge0) / (edge1 - edge0))
	return t * t * (3 - 2*t)
}

func srgbToLinear(c float64) float64 {
	if c <= 0.04045 {
		return c / 12.92
	}
	return math.Pow((c+0.055)/1.055, 2.4)
}

func linearToSRGB(c float64) float64 {
	c = clamp01(c)
	if c <= 0.0031308 {
		return 12.92 * c
	}
	return 1.055*math.Pow(c, 1.0/2.4) - 0.055
}

type vec2 struct {
	x, y float64
}

func distToSegment(px, py, ax, ay, bx, by float64) float64 {
	abx, aby := bx-ax, by-ay
	apx, apy := px-ax, py-ay
	denom := abx*abx + aby*aby
	if denom == 0 {
		return math.Hypot(apx, apy)
	}
	t := clamp01((apx*abx + apy*aby) / denom)
	cx, cy := ax+t*abx, ay+t*aby
	return math.Hypot(px-cx, py-cy)
}

func cubicBezier(p0, p1, p2, p3 vec2, t float64) vec2 {
	mt := 1 - t
	return vec2{
		x: mt*mt*mt*p0.x + 3*mt*mt*t*p1.x + 3*mt*t*t*p2.x + t*t*t*p3.x,
		y: mt*mt*mt*p0.y + 3*mt*mt*t*p1.y + 3*mt*t*t*p2.y + t*t*t*p3.y,
	}
}

// buildShieldPolygon constructs a strictly symmetric, high-craft geometric shield
// polyline by defining the right half with smooth cubic Beziers and mirroring it
// identically onto the left half.
func buildShieldPolygon(scale, offsetY float64) []vec2 {
	var right []vec2

	addCurve := func(p0, p1, p2, p3 vec2, steps int) {
		for i := 1; i <= steps; i++ {
			right = append(right, cubicBezier(p0, p1, p2, p3, float64(i)/float64(steps)))
		}
	}

	// Start at top center crest (x = 0)
	topCrest := vec2{0.0, -0.256}
	right = append(right, topCrest)

	// 1. Gently arched upper crest curving gracefully to right shoulder corner
	shoulderStart := vec2{0.184, -0.208}
	addCurve(
		topCrest,
		vec2{0.072, -0.256},
		vec2{0.136, -0.232},
		shoulderStart,
		20,
	)

	// 2. Smoothly rounded top-right shoulder into upper vertical-tapered flank
	flankTop := vec2{0.220, -0.156}
	addCurve(
		shoulderStart,
		vec2{0.208, -0.197},
		vec2{0.220, -0.180},
		flankTop,
		14,
	)

	// 3. Flank tapering almost imperceptibly down to mid-belly
	flankMid := vec2{0.214, 0.002}
	addCurve(
		flankTop,
		vec2{0.220, -0.102},
		vec2{0.219, -0.048},
		flankMid,
		12,
	)

	// 4. Sweeping heraldic curve toward bottom apex with subtle rounded tip
	apexEdge := vec2{0.018, 0.254}
	addCurve(
		flankMid,
		vec2{0.204, 0.118},
		vec2{0.118, 0.210},
		apexEdge,
		42,
	)

	// 5. Crisp gently rounded bottom tip reaching x = 0
	apexTip := vec2{0.0, 0.262}
	addCurve(
		apexEdge,
		vec2{0.010, 0.259},
		vec2{0.005, 0.262},
		apexTip,
		6,
	)

	// Assemble closed symmetric polygon: right half top->bottom, mirrored left half bottom->top
	pts := make([]vec2, 0, len(right)*2-2)
	for _, p := range right {
		pts = append(pts, vec2{p.x * scale, p.y*scale + offsetY})
	}
	for i := len(right) - 2; i >= 1; i-- {
		p := right[i]
		pts = append(pts, vec2{-p.x * scale, p.y*scale + offsetY})
	}
	return pts
}

func polygonSDF(px, py float64, poly []vec2) float64 {
	n := len(poly)
	minDist := math.MaxFloat64
	inside := false
	for i, j := 0, n-1; i < n; j, i = i, i+1 {
		xi, yi := poly[i].x, poly[i].y
		xj, yj := poly[j].x, poly[j].y
		d := distToSegment(px, py, xi, yi, xj, yj)
		if d < minDist {
			minDist = d
		}
		if ((yi > py) != (yj > py)) && (px < (xj-xi)*(py-yi)/(yj-yi+1e-30)+xi) {
			inside = !inside
		}
	}
	if inside {
		return -minDist
	}
	return minDist
}

// squircleSDF returns a signed distance approximation for a macOS continuous squircle.
// halfSize is half the width/height; n ~ 4.8 closely matches macOS Big Sur / Sonoma icon corners.
func squircleSDF(px, py, halfSize, n float64) float64 {
	ax := math.Abs(px) / halfSize
	ay := math.Abs(py) / halfSize
	val := math.Pow(ax, n) + math.Pow(ay, n)
	r := math.Pow(val, 1.0/n)
	// Gradient magnitude scaling gives a clean Euclidean distance estimate near the boundary.
	gx := math.Pow(ax, n-1)
	gy := math.Pow(ay, n-1)
	gmag := math.Hypot(gx, gy)
	if gmag < 1e-12 {
		return -halfSize
	}
	d := (val - 1.0) / (n * gmag) * halfSize
	if r < 1.0 && d > 0 {
		d = -d
	}
	return d
}

// keyholeSDF computes a crisp geometric precision keyhole (circle + slightly tapered rounded trapezoid).
func keyholeSDF(px, py, scale, offsetY float64) float64 {
	// Upper bore circle
	cx, cy := 0.0, -0.048*scale+offsetY
	cr := 0.064 * scale
	dCircle := math.Hypot(px-cx, py-cy) - cr

	// Lower stem trapezoid with rounded bottom corners
	syTop := -0.022*scale + offsetY
	syBot := 0.122*scale + offsetY
	halfWTop := 0.029 * scale
	halfWBot := 0.045 * scale
	roundR := 0.011 * scale

	// Shift inward by roundR so we can round the corners nicely
	innerTop := syTop + roundR
	innerBot := syBot - roundR
	if innerBot < innerTop {
		innerBot = innerTop
	}
	ty := clamp01((py - innerTop) / (innerBot - innerTop))
	halfW := lerp(halfWTop, halfWBot, ty) - roundR
	if halfW < 0 {
		halfW = 0
	}

	dx := math.Abs(px) - halfW
	dy := math.Abs(py-(innerTop+innerBot)*0.5) - (innerBot-innerTop)*0.5
	ox := math.Max(dx, 0)
	oy := math.Max(dy, 0)
	dStem := math.Hypot(ox, oy) + math.Min(math.Max(dx, dy), 0) - roundR

	return math.Min(dCircle, dStem)
}

type rgb struct {
	r, g, b float64 // linear 0..1
}

func hexLinear(h uint32) rgb {
	return rgb{
		r: srgbToLinear(float64((h>>16)&0xFF) / 255.0),
		g: srgbToLinear(float64((h>>8)&0xFF) / 255.0),
		b: srgbToLinear(float64(h&0xFF) / 255.0),
	}
}

func mixRGB(a, b rgb, t float64) rgb {
	return rgb{
		r: lerp(a.r, b.r, t),
		g: lerp(a.g, b.g, t),
		b: lerp(a.b, b.b, t),
	}
}

func blendOver(dstR, dstG, dstB, dstA, srcR, srcG, srcB, srcA float64) (float64, float64, float64, float64) {
	outA := srcA + dstA*(1-srcA)
	if outA <= 1e-12 {
		return 0, 0, 0, 0
	}
	outR := (srcR*srcA + dstR*dstA*(1-srcA)) / outA
	outG := (srcG*srcA + dstG*dstA*(1-srcA)) / outA
	outB := (srcB*srcA + dstB*dstA*(1-srcA)) / outA
	return outR, outG, outB, outA
}

type renderConfig struct {
	size        int
	sqHalf      float64
	shieldScale float64
	shieldY     float64
	withShadow  bool
	withDetail  bool
}

func renderIcon(cfg renderConfig) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, cfg.size, cfg.size))
	n := cfg.size
	aa := 1.15 / float64(n)

	// Palette in linear light space (crisp deep sapphire / cobalt -> midnight slate)
	colTop := hexLinear(0x1D4ED8)    // royal sapphire
	colMid := hexLinear(0x15368C)    // pure cobalt
	colBot := hexLinear(0x0F172A)    // deep slate midnight
	colGlow := hexLinear(0x3892F6)   // crisp sapphire halo (zero violet cast)
	colRim := hexLinear(0xDBEAFE)    // ice-blue inner top highlight
	colShieldA := hexLinear(0xFFFFFF)
	colShieldB := hexLinear(0xEAF1FE)
	colShieldR := hexLinear(0xDEE8FA)
	colKeyTop := hexLinear(0x122A6B)
	colKeyBot := hexLinear(0x0A1228)
	colKeyAccent := hexLinear(0x2563EB)

	shieldPoly := buildShieldPolygon(cfg.shieldScale, cfg.shieldY)
	// Slightly offset copy for soft drop shadow behind shield
	shieldShadowPoly := buildShieldPolygon(cfg.shieldScale*1.005, cfg.shieldY+0.017)

	for py := 0; py < n; py++ {
		y := (float64(py)+0.5)/float64(n) - 0.5
		for px := 0; px < n; px++ {
			x := (float64(px)+0.5)/float64(n) - 0.5

			var r, g, b, a float64

			// 1. Optional soft macOS-style ambient drop shadow beneath the squircle
			if cfg.withShadow {
				sdShadow := squircleSDF(x, y-0.016, cfg.sqHalf*0.992, 4.8)
				if sdShadow < 0.068 {
					sh := 1.0 - smoothstep(-0.008, 0.056, sdShadow)
					sh = sh * sh * 0.34
					r, g, b, a = blendOver(r, g, b, a, 0.008, 0.014, 0.04, sh)
				}
				// Tight contact shadow directly under bottom edge
				sdContact := squircleSDF(x, y-0.007, cfg.sqHalf*0.998, 4.8)
				if sdContact < 0.022 {
					cs := (1.0 - smoothstep(-0.004, 0.020, sdContact)) * 0.22
					r, g, b, a = blendOver(r, g, b, a, 0.005, 0.010, 0.03, cs)
				}
			}

			// 2. Squircle body
			sd := squircleSDF(x, y, cfg.sqHalf, 4.8)
			bodyCov := 1.0 - smoothstep(-aa, aa, sd)
			if bodyCov > 0 {
				// Vertical gradient across the squircle height
				v := clamp01((y + cfg.sqHalf) / (2 * cfg.sqHalf))
				var bg rgb
				if v < 0.52 {
					bg = mixRGB(colTop, colMid, v/0.52)
				} else {
					bg = mixRGB(colMid, colBot, (v-0.52)/0.48)
				}

				// Soft radial sapphire glow centered behind upper half of shield
				gd := math.Hypot(x*1.0, (y+0.09)*1.08) / (cfg.sqHalf * 1.15)
				glow := math.Pow(clamp01(1.0-gd), 2.1) * 0.28
				bg = mixRGB(bg, colGlow, glow)

				// Subtle corner vignette for refined tactile depth
				vig := smoothstep(0.62, 1.32, math.Hypot(x/cfg.sqHalf, y/cfg.sqHalf)) * 0.22
				bg = rgb{bg.r * (1 - vig), bg.g * (1 - vig), bg.b * (1 - vig)}

				// Very subtle top-down translucent glass dome sheen on upper third
				if y < -0.02*cfg.sqHalf {
					sheenT := smoothstep(0.05, 0.95, clamp01(-y/cfg.sqHalf))
					sheen := sheenT * sheenT * 0.065
					bg = mixRGB(bg, colRim, sheen)
				}

				// Subtle recessed precision vault ring behind the shield (ultra faint texture)
				if cfg.withDetail {
					ringDist := math.Abs(math.Hypot(x, y-cfg.shieldY) - 0.305*cfg.sqHalf/0.415)
					ringCov := (1.0 - smoothstep(0.0, 0.0055, ringDist)) * 0.06
					if ringCov > 0 {
						bg = mixRGB(bg, colRim, ringCov)
					}
				}

				// Crisp inner top highlight rim around squircle perimeter
				innerBand := smoothstep(-0.0095, -0.0035, sd) * (1.0 - smoothstep(-0.0020, 0.0008, sd))
				if innerBand > 0 {
					// Stronger at the top, fading gently along sides, tiny cool hint at bottom
					topWeight := clamp01(1.0 - (v * 1.45))
					rimAlpha := innerBand * (0.045 + 0.36*topWeight*topWeight)
					bg = mixRGB(bg, colRim, rimAlpha)
				}
				// Hairline dark outer edge bevel inside bottom border
				if v > 0.65 && sd > -0.007 && sd < 0.001 {
					botEdge := smoothstep(-0.007, -0.001, sd) * smoothstep(0.65, 1.0, v) * 0.24
					bg = rgb{bg.r * (1 - botEdge), bg.g * (1 - botEdge), bg.b * (1 - botEdge)}
				}

				// 3. Soft drop shadow beneath shield emblem
				if y > -0.35 && y < 0.35 && math.Abs(x) < 0.32 {
					dSh := polygonSDF(x, y, shieldShadowPoly)
					if dSh < 0.052 {
						shCov := (1.0 - smoothstep(-0.006, 0.048, dSh))
						shCov = shCov * shCov * 0.44
						bg = mixRGB(bg, rgb{0.004, 0.009, 0.032}, shCov)
					}
				}

				// 4. White geometric security shield
				dShield := polygonSDF(x, y, shieldPoly)
				shieldCov := 1.0 - smoothstep(-aa, aa, dShield)
				if shieldCov > 0 {
					sv := clamp01((y - (cfg.shieldY - 0.26*cfg.shieldScale)) / (0.54 * cfg.shieldScale))
					sCol := mixRGB(colShieldA, colShieldB, sv)
					// Ultra-subtle heraldic vertical split (right face ~3.5% cooler)
					split := smoothstep(-0.0025, 0.0025, x)
					if split > 0 {
						sCol = mixRGB(sCol, mixRGB(colShieldA, colShieldR, 0.48+0.52*sv), split*0.36)
					}

					// Faint crisp inner shield rim accent along outer boundary
					shEdge := smoothstep(-0.006, -0.0012, dShield) * (1.0 - sv*0.55) * 0.28
					sCol = mixRGB(sCol, rgb{1, 1, 1}, shEdge)

					// Subtle inner chamfer outline inside shield for precision craft
					if cfg.withDetail {
						innerLine := math.Abs(dShield + 0.022*cfg.shieldScale)
						lineCov := (1.0 - smoothstep(0.0, 0.0038*cfg.shieldScale, innerLine)) * 0.12
						if lineCov > 0 {
							sCol = mixRGB(sCol, colKeyAccent, lineCov)
						}
					}

					// 5. Precision keyhole cut-out inside shield
					dKey := keyholeSDF(x, y, cfg.shieldScale, cfg.shieldY)
					keyCov := 1.0 - smoothstep(-aa, aa, dKey)
					if keyCov > 0 {
						kv := clamp01((y - (cfg.shieldY - 0.115*cfg.shieldScale)) / (0.25 * cfg.shieldScale))
						kCol := mixRGB(colKeyTop, colKeyBot, kv)
						// Tiny inner royal-blue bottom specular inside keyhole lip
						lip := smoothstep(-0.007*cfg.shieldScale, -0.001*cfg.shieldScale, dKey) * clamp01(1.0-kv*1.2)
						kCol = mixRGB(kCol, colKeyAccent, lip*0.38)
						sCol = mixRGB(sCol, kCol, keyCov)
					}

					bg = mixRGB(bg, sCol, shieldCov)
				}

				r, g, b, a = blendOver(r, g, b, a, bg.r, bg.g, bg.b, bodyCov)
			}

			// Encode back to sRGB NRGBA
			idx := (py*n + px) * 4
			img.Pix[idx+0] = uint8(math.Round(linearToSRGB(r) * 255))
			img.Pix[idx+1] = uint8(math.Round(linearToSRGB(g) * 255))
			img.Pix[idx+2] = uint8(math.Round(linearToSRGB(b) * 255))
			img.Pix[idx+3] = uint8(math.Round(clamp01(a) * 255))
		}
	}
	return img
}

// downsampleArea averages src in linear-premultiplied RGBA to produce a razor-sharp dst.
func downsampleArea(src *image.NRGBA, dstSize int) *image.NRGBA {
	srcSize := src.Bounds().Dx()
	if srcSize == dstSize {
		return src
	}
	dst := image.NewNRGBA(image.Rect(0, 0, dstSize, dstSize))
	scale := float64(srcSize) / float64(dstSize)

	for dy := 0; dy < dstSize; dy++ {
		sy0 := float64(dy) * scale
		sy1 := float64(dy+1) * scale
		iy0 := int(math.Floor(sy0))
		iy1 := int(math.Ceil(sy1))
		if iy1 > srcSize {
			iy1 = srcSize
		}
		for dx := 0; dx < dstSize; dx++ {
			sx0 := float64(dx) * scale
			sx1 := float64(dx+1) * scale
			ix0 := int(math.Floor(sx0))
			ix1 := int(math.Ceil(sx1))
			if ix1 > srcSize {
				ix1 = srcSize
			}

			var sumR, sumG, sumB, sumA, sumW float64
			for sy := iy0; sy < iy1; sy++ {
				wy := math.Min(float64(sy+1), sy1) - math.Max(float64(sy), sy0)
				if wy <= 0 {
					continue
				}
				for sx := ix0; sx < ix1; sx++ {
					wx := math.Min(float64(sx+1), sx1) - math.Max(float64(sx), sx0)
					if wx <= 0 {
						continue
					}
					w := wx * wy
					i := (sy*srcSize + sx) * 4
					a := float64(src.Pix[i+3]) / 255.0
					r := srgbToLinear(float64(src.Pix[i+0]) / 255.0)
					g := srgbToLinear(float64(src.Pix[i+1]) / 255.0)
					b := srgbToLinear(float64(src.Pix[i+2]) / 255.0)
					sumR += r * a * w
					sumG += g * a * w
					sumB += b * a * w
					sumA += a * w
					sumW += w
				}
			}

			outIdx := (dy*dstSize + dx) * 4
			if sumA <= 1e-12 || sumW <= 1e-12 {
				continue
			}
			a := sumA / sumW
			r := sumR / sumA
			g := sumG / sumA
			b := sumB / sumA
			dst.Pix[outIdx+0] = uint8(math.Round(linearToSRGB(r) * 255))
			dst.Pix[outIdx+1] = uint8(math.Round(linearToSRGB(g) * 255))
			dst.Pix[outIdx+2] = uint8(math.Round(linearToSRGB(b) * 255))
			dst.Pix[outIdx+3] = uint8(math.Round(clamp01(a) * 255))
		}
	}
	return dst
}

func encodePNG(img *image.NRGBA) ([]byte, error) {
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encodeICODIB encodes an NRGBA image as a standard Windows 32-bit BGRA DIB icon frame
// (40-byte BITMAPINFOHEADER with biHeight=2*h, bottom-up BGRA XOR pixels, and 1-bpp AND mask).
// Windows shell APIs (ExtractAssociatedIcon, Explorer, taskbar) expect BMP/DIB for sizes < 256
// and PNG compression only for 256x256.
func encodeICODIB(img *image.NRGBA) []byte {
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()
	xorSize := w * h * 4
	andStride := ((w + 31) / 32) * 4
	andSize := andStride * h

	var buf bytes.Buffer
	buf.Grow(40 + xorSize + andSize)
	// BITMAPINFOHEADER (40 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(40))               // biSize
	_ = binary.Write(&buf, binary.LittleEndian, int32(w))                 // biWidth
	_ = binary.Write(&buf, binary.LittleEndian, int32(h*2))               // biHeight (XOR + AND)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))                // biPlanes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))               // biBitCount
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                // biCompression (BI_RGB)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(xorSize+andSize))  // biSizeImage
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))                 // biXPelsPerMeter
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))                 // biYPelsPerMeter
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                // biClrUsed
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))                // biClrImportant

	// Bottom-up 32-bit BGRA XOR bitmap
	xorRow := make([]byte, w*4)
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			off := img.PixOffset(x, y)
			r := img.Pix[off+0]
			g := img.Pix[off+1]
			b := img.Pix[off+2]
			a := img.Pix[off+3]
			dx := x * 4
			xorRow[dx+0] = b
			xorRow[dx+1] = g
			xorRow[dx+2] = r
			xorRow[dx+3] = a
		}
		buf.Write(xorRow)
	}

	// Bottom-up 1-bpp AND mask (1 = transparent where alpha == 0)
	andRow := make([]byte, andStride)
	for y := h - 1; y >= 0; y-- {
		clear(andRow)
		for x := 0; x < w; x++ {
			off := img.PixOffset(x, y)
			if img.Pix[off+3] == 0 {
				andRow[x/8] |= 0x80 >> uint(x%8)
			}
		}
		buf.Write(andRow)
	}

	return buf.Bytes()
}

// buildICO builds a multi-resolution PNG-in-ICO container.
func buildICO(sizes []int, pngData map[int][]byte) ([]byte, error) {
	var buf bytes.Buffer
	// ICONDIR (6 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))          // reserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))          // type: icon
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes))) // count

	offset := uint32(6 + 16*len(sizes))
	for _, s := range sizes {
		data := pngData[s]
		bDim := uint8(s)
		if s >= 256 {
			bDim = 0
		}
		buf.WriteByte(bDim) // bWidth
		buf.WriteByte(bDim) // bHeight
		buf.WriteByte(0)    // bColorCount
		buf.WriteByte(0)    // bReserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(data)))
		_ = binary.Write(&buf, binary.LittleEndian, offset)
		offset += uint32(len(data))
	}
	for _, s := range sizes {
		buf.Write(pngData[s])
	}
	return buf.Bytes(), nil
}

// buildICNS builds a standard Apple ICNS container using PNG-encoded icon chunks.
func buildICNS(pngData map[int][]byte) ([]byte, error) {
	type icnsChunk struct {
		ostype string
		size   int
	}
	chunks := []icnsChunk{
		{"ic11", 32},   // 16x16@2x
		{"ic12", 64},   // 32x32@2x
		{"ic07", 128},  // 128x128
		{"ic13", 256},  // 128x128@2x
		{"ic08", 256},  // 256x256
		{"ic14", 512},  // 256x256@2x
		{"ic09", 512},  // 512x512
		{"ic10", 1024}, // 512x512@2x (1024x1024)
	}

	totalLen := uint32(8)
	for _, ch := range chunks {
		data, ok := pngData[ch.size]
		if !ok {
			return nil, fmt.Errorf("missing PNG size %d for %s", ch.size, ch.ostype)
		}
		totalLen += uint32(8 + len(data))
	}

	var buf bytes.Buffer
	buf.WriteString("icns")
	_ = binary.Write(&buf, binary.BigEndian, totalLen)
	for _, ch := range chunks {
		data := pngData[ch.size]
		buf.WriteString(ch.ostype)
		_ = binary.Write(&buf, binary.BigEndian, uint32(8+len(data)))
		buf.Write(data)
	}
	return buf.Bytes(), nil
}

// buildWindowsSYSO generates a minimal valid Windows COFF object (.syso) containing
// a .rsrc section with RT_ICON (3) and RT_GROUP_ICON (14) entries.
//
// machine: 0x8664 (amd64) or 0xAA64 (arm64)
// relocType: 0x0003 (IMAGE_REL_AMD64_ADDR32NB) or 0x0002 (IMAGE_REL_ARM64_ADDR32NB)
func buildWindowsSYSO(machine uint16, relocType uint16, sizes []int, pngData map[int][]byte) ([]byte, error) {
	const (
		rtIcon      = 3
		rtGroupIcon = 14
		langUSEng   = 0x0409
		groupID     = 1
	)

	// Build GRPICONDIR payload for RT_GROUP_ICON.
	var grp bytes.Buffer
	_ = binary.Write(&grp, binary.LittleEndian, uint16(0))          // idReserved
	_ = binary.Write(&grp, binary.LittleEndian, uint16(1))          // idType (1 = icon)
	_ = binary.Write(&grp, binary.LittleEndian, uint16(len(sizes))) // idCount
	for i, s := range sizes {
		data := pngData[s]
		bDim := uint8(s)
		if s >= 256 {
			bDim = 0
		}
		grp.WriteByte(bDim)
		grp.WriteByte(bDim)
		grp.WriteByte(0) // bColorCount
		grp.WriteByte(0) // bReserved
		_ = binary.Write(&grp, binary.LittleEndian, uint16(1))
		_ = binary.Write(&grp, binary.LittleEndian, uint16(32))
		_ = binary.Write(&grp, binary.LittleEndian, uint32(len(data)))
		_ = binary.Write(&grp, binary.LittleEndian, uint16(i+1)) // nID matches RT_ICON ID
	}
	grpBytes := grp.Bytes()

	// Layout of .rsrc section:
	//   [0]     rootDir (16 + 2*8 = 32 bytes)
	//   [32]    iconNameDir (16 + N*8 bytes)
	//   [...]   groupNameDir (16 + 1*8 = 24 bytes)
	//   [...]   N icon langDirs (24 bytes each)
	//   [...]   1 group langDir (24 bytes)
	//   [...]   N icon dataEntries (16 bytes each)
	//   [...]   1 group dataEntry (16 bytes)
	//   [...]   raw PNG payloads (4-byte aligned)
	//   [...]   raw GRPICONDIR payload (4-byte aligned)

	nIcons := len(sizes)
	rootDirOff := uint32(0)
	rootDirSize := uint32(16 + 2*8)

	iconNameDirOff := rootDirOff + rootDirSize
	iconNameDirSize := uint32(16 + nIcons*8)

	groupNameDirOff := iconNameDirOff + iconNameDirSize
	groupNameDirSize := uint32(16 + 1*8)

	iconLangDirOff := make([]uint32, nIcons)
	cursor := groupNameDirOff + groupNameDirSize
	for i := 0; i < nIcons; i++ {
		iconLangDirOff[i] = cursor
		cursor += 24
	}
	groupLangDirOff := cursor
	cursor += 24

	iconDataEntryOff := make([]uint32, nIcons)
	for i := 0; i < nIcons; i++ {
		iconDataEntryOff[i] = cursor
		cursor += 16
	}
	groupDataEntryOff := cursor
	cursor += 16

	align4 := func(v uint32) uint32 {
		return (v + 3) &^ 3
	}

	iconPayloadOff := make([]uint32, nIcons)
	for i, s := range sizes {
		cursor = align4(cursor)
		iconPayloadOff[i] = cursor
		cursor += uint32(len(pngData[s]))
	}
	cursor = align4(cursor)
	groupPayloadOff := cursor
	cursor += uint32(len(grpBytes))
	cursor = align4(cursor)
	rsrcSize := cursor

	rsrc := make([]byte, rsrcSize)

	writeDir := func(off uint32, idEntries uint16) {
		// Characteristics, TimeDateStamp, MajorVersion, MinorVersion, NumberOfNamedEntries = 0
		binary.LittleEndian.PutUint16(rsrc[off+14:off+16], idEntries)
	}
	writeDirEntry := func(off uint32, id uint32, value uint32) {
		binary.LittleEndian.PutUint32(rsrc[off:off+4], id)
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], value)
	}
	writeDataEntry := func(off uint32, dataOff uint32, dataSize uint32) {
		binary.LittleEndian.PutUint32(rsrc[off:off+4], dataOff)
		binary.LittleEndian.PutUint32(rsrc[off+4:off+8], dataSize)
		// CodePage = 0, Reserved = 0
	}

	const dirFlag = uint32(0x80000000)

	// Level 1: root (sorted by ID: 3, 14)
	writeDir(rootDirOff, 2)
	writeDirEntry(rootDirOff+16, rtIcon, dirFlag|iconNameDirOff)
	writeDirEntry(rootDirOff+24, rtGroupIcon, dirFlag|groupNameDirOff)

	// Level 2: RT_ICON names (IDs 1..N)
	writeDir(iconNameDirOff, uint16(nIcons))
	for i := 0; i < nIcons; i++ {
		writeDirEntry(iconNameDirOff+16+uint32(i)*8, uint32(i+1), dirFlag|iconLangDirOff[i])
	}

	// Level 2: RT_GROUP_ICON name (ID 1)
	writeDir(groupNameDirOff, 1)
	writeDirEntry(groupNameDirOff+16, groupID, dirFlag|groupLangDirOff)

	// Level 3: Language directories -> data entries
	for i := 0; i < nIcons; i++ {
		writeDir(iconLangDirOff[i], 1)
		writeDirEntry(iconLangDirOff[i]+16, langUSEng, iconDataEntryOff[i])
		writeDataEntry(iconDataEntryOff[i], iconPayloadOff[i], uint32(len(pngData[sizes[i]])))
		copy(rsrc[iconPayloadOff[i]:], pngData[sizes[i]])
	}
	writeDir(groupLangDirOff, 1)
	writeDirEntry(groupLangDirOff+16, langUSEng, groupDataEntryOff)
	writeDataEntry(groupDataEntryOff, groupPayloadOff, uint32(len(grpBytes)))
	copy(rsrc[groupPayloadOff:], grpBytes)

	// Relocations (one ADDR32NB per IMAGE_RESOURCE_DATA_ENTRY.OffsetToData)
	type reloc struct {
		va   uint32
		sym  uint32
		typ  uint16
	}
	relocs := make([]reloc, 0, nIcons+1)
	for i := 0; i < nIcons; i++ {
		relocs = append(relocs, reloc{va: iconDataEntryOff[i], sym: 0, typ: relocType})
	}
	relocs = append(relocs, reloc{va: groupDataEntryOff, sym: 0, typ: relocType})

	const (
		coffHdrSize = 20
		secHdrSize  = 40
	)
	rawOff := uint32(coffHdrSize + secHdrSize)
	relocOff := rawOff + rsrcSize
	symOff := relocOff + uint32(len(relocs)*10)

	var out bytes.Buffer
	// COFF Header (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, machine)
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))    // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))    // TimeDateStamp (deterministic)
	_ = binary.Write(&out, binary.LittleEndian, symOff)       // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))    // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))    // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))    // Characteristics

	// Section Header (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, rsrcSize)                 // SizeOfRawData
	_ = binary.Write(&out, binary.LittleEndian, rawOff)                   // PointerToRawData
	_ = binary.Write(&out, binary.LittleEndian, relocOff)                 // PointerToRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocs)))      // NumberOfRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))                // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint32(0x40300040))       // INIT_DATA | ALIGN_4BYTES | MEM_READ

	// .rsrc raw data
	out.Write(rsrc)

	// Relocations (10 bytes each)
	for _, rel := range relocs {
		_ = binary.Write(&out, binary.LittleEndian, rel.va)
		_ = binary.Write(&out, binary.LittleEndian, rel.sym)
		_ = binary.Write(&out, binary.LittleEndian, rel.typ)
	}

	// Symbol table (18 bytes: static section symbol ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))  // SectionNumber (1-based)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0)) // Type
	out.WriteByte(3)                                       // StorageClass: IMAGE_SYM_CLASS_STATIC
	out.WriteByte(0)                                       // NumberOfAuxSymbols

	// Empty COFF String Table (4-byte length = 4)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes(), nil
}

func mustWriteFile(path string, data []byte) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		panic(err)
	}
	fmt.Printf("wrote %s (%d bytes)\n", path, len(data))
}

func main() {
	// Master 2048x2048 supersampled macOS/high-res icon (clean squircle grid + subtle drop shadow)
	master := renderIcon(renderConfig{
		size:        renderSize,
		sqHalf:      0.415,
		shieldScale: 0.96,
		shieldY:     -0.004,
		withShadow:  true,
		withDetail:  true,
	})

	// Tight shadowless master for tiny Windows taskbar/tray sizes (16, 32, 48)
	// so the shield + keyhole remain razor sharp and optically balanced at small pixel sizes.
	masterTight := renderIcon(renderConfig{
		size:        1024,
		sqHalf:      0.460,
		shieldScale: 1.09,
		shieldY:     -0.002,
		withShadow:  false,
		withDetail:  false,
	})

	pngMain := make(map[int][]byte)
	for _, s := range []int{1024, 512, 256, 128, 64, 32} {
		img := downsampleArea(master, s)
		data, err := encodePNG(img)
		if err != nil {
			panic(err)
		}
		pngMain[s] = data
	}

	icoFrames := make(map[int][]byte)
	icoSizes := []int{16, 32, 48, 64, 128, 256}
	for _, s := range icoSizes {
		var img *image.NRGBA
		if s <= 48 {
			img = downsampleArea(masterTight, s)
		} else {
			img = downsampleArea(master, s)
		}
		if s >= 256 {
			data, err := encodePNG(img)
			if err != nil {
				panic(err)
			}
			icoFrames[s] = data
		} else {
			icoFrames[s] = encodeICODIB(img)
		}
	}

	// Standalone PNGs for Linux & documentation/preview
	mustWriteFile("packaging/icons/mygo-gpg-1024.png", pngMain[1024])
	mustWriteFile("packaging/icons/mygo-gpg-256.png", pngMain[256])

	// Windows multi-size .ico (32-bit DIB for <=128px, PNG for 256px)
	icoBytes, err := buildICO(icoSizes, icoFrames)
	if err != nil {
		panic(err)
	}
	mustWriteFile("packaging/icons/mygo-gpg.ico", icoBytes)

	// macOS AppIcon.icns
	icnsBytes, err := buildICNS(pngMain)
	if err != nil {
		panic(err)
	}
	mustWriteFile("packaging/macos/AppIcon.icns", icnsBytes)

	// Windows COFF .syso resource files (CGO_ENABLED=0 native go build embedding)
	sysoAMD64, err := buildWindowsSYSO(0x8664, 0x0003, icoSizes, icoFrames)
	if err != nil {
		panic(err)
	}
	mustWriteFile("cmd/mygo-gpg/resource_windows_amd64.syso", sysoAMD64)

	sysoARM64, err := buildWindowsSYSO(0xAA64, 0x0002, icoSizes, icoFrames)
	if err != nil {
		panic(err)
	}
	mustWriteFile("cmd/mygo-gpg/resource_windows_arm64.syso", sysoARM64)
}
