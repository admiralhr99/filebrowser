package img

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"image/draw"
	"io"
	"testing"
)

// shortPaletteBMP returns an image whose pixels all have the color 5, although
// there is only one.
func shortPaletteBMP(width, height int) []byte {
	stride := (width + 3) &^ 3
	var file bytes.Buffer
	file.WriteString("BM")
	for _, v := range []any{
		uint32(58 + stride*height), uint32(0), uint32(58), // sizes and offset of the pixels
		uint32(40), int32(width), int32(height), uint16(1), uint16(8), // 8 bits per pixel
		uint32(0), uint32(0), uint32(0), uint32(0), uint32(1), uint32(0), // one color
		uint32(0xffffff),
	} {
		_ = binary.Write(&file, binary.LittleEndian, v)
	}
	file.Write(bytes.Repeat([]byte{5}, stride*height))
	return file.Bytes()
}

// shortPaletteTIFF is the same as shortPaletteBMP for the other format.
func shortPaletteTIFF(width, height int) []byte {
	const entries = 9
	pixels := 8 + 2 + entries*12 + 4
	colors := pixels + width*height
	var file bytes.Buffer
	file.WriteString("II*\x00")
	write := func(values ...any) {
		for _, v := range values {
			_ = binary.Write(&file, binary.LittleEndian, v)
		}
	}
	write(uint32(8), uint16(entries))
	for _, entry := range [entries][3]int{
		{256, 4, width}, {257, 4, height}, {258, 3, 8}, {259, 3, 1}, {262, 3, 3},
		{273, 4, pixels}, {278, 4, height}, {279, 4, width * height}, {320, 3, colors},
	} {
		count := uint32(1)
		if entry[0] == 320 {
			count = 3 // red, green and blue of one color
		}
		write(uint16(entry[0]), uint16(entry[1]), count, uint32(entry[2]))
	}
	write(uint32(0))
	file.Write(bytes.Repeat([]byte{5}, width*height))
	write(uint16(0xffff), uint16(0xffff), uint16(0xffff))
	return file.Bytes()
}

// Regression for CVE-2023-36308: the library that was used for this panicked in
// a goroutine of its own if a pixel had a color that is not in the palette, which
// would have ended the server. Such files must be rejected.
func TestResizeRejectsShortPalette(t *testing.T) {
	for name, file := range map[string][]byte{"bmp": shortPaletteBMP(300, 300), "tiff": shortPaletteTIFF(300, 300)} {
		if _, _, err := image.DecodeConfig(bytes.NewReader(file)); err != nil {
			t.Fatalf("%s: the file is not what the test is about: %v", name, err)
		}
		for _, quality := range []Quality{QualityHigh, QualityMedium, QualityLow} {
			err := New(1).Resize(context.Background(), bytes.NewReader(file), 100, 100, io.Discard, WithQuality(quality))
			if err == nil {
				t.Errorf("%s, %v: the file has been accepted", name, quality)
			}
		}
	}
}

func TestScaleAverage(t *testing.T) {
	// The colors are those of the pixels from left to right, and top to bottom.
	pixels := func(width int, values ...uint8) *image.Gray {
		// A part of a larger image does not start at the origin.
		img := image.NewGray(image.Rect(0, 0, width+7, len(values)/width+5))
		for i, value := range values {
			img.SetGray(3+i%width, 2+i/width, color.Gray{Y: value})
		}
		return img.SubImage(image.Rect(3, 2, 3+width, 2+len(values)/width)).(*image.Gray)
	}

	for name, tc := range map[string]struct {
		img           *image.Gray
		width, height int
		want          []uint8
	}{
		"half":           {pixels(4, 0, 100, 10, 10, 100, 200, 10, 11, 1, 1, 0, 0, 1, 1, 0, 0), 2, 2, []uint8{100, 10, 1, 0}},
		"different size": {pixels(5, 0, 10, 20, 30, 40), 2, 1, []uint8{10, 35}},
		"same size":      {pixels(2, 1, 2, 3, 4), 2, 2, []uint8{1, 2, 3, 4}},
		"larger":         {pixels(2, 1, 2), 4, 2, []uint8{1, 1, 2, 2, 1, 1, 2, 2}},
		"single pixel":   {pixels(3, 10, 20, 33), 1, 1, []uint8{21}},
	} {
		got := scale(tc.img, tc.img.Bounds(), tc.width, tc.height, QualityMedium)
		for i, want := range tc.want {
			if c := got.RGBAAt(i%tc.width, i/tc.width); c != (color.RGBA{want, want, want, 255}) {
				t.Errorf("%s: pixel %d = %v, want %d", name, i, c, want)
			}
		}
	}

	// What is transparent must not affect the color.
	img := image.NewNRGBA(image.Rect(0, 0, 2, 1))
	img.SetNRGBA(0, 0, color.NRGBA{R: 200, A: 255})
	img.SetNRGBA(1, 0, color.NRGBA{G: 255})
	if got := color.NRGBAModel.Convert(scale(img, img.Rect, 1, 1, QualityMedium).At(0, 0)).(color.NRGBA); got.R < 199 || got.G != 0 || got.A != 128 {
		t.Errorf("color = %v", got)
	}
}

func TestFitAndFill(t *testing.T) {
	for _, tc := range []struct{ width, height, maxWidth, maxHeight, fitWidth, fitHeight int }{
		{4000, 2000, 1080, 1080, 1080, 540},
		{2000, 4000, 1080, 1080, 540, 1080},
		{3000, 1, 1080, 1080, 1080, 1},
		{1, 3000, 1080, 1080, 1, 1080},
		{100, 50, 1080, 1080, 100, 50},
		{100, 2000, 200, 100, 5, 100},
	} {
		img := image.NewGray(image.Rect(0, 0, tc.width, tc.height))
		if got := fit(img, tc.maxWidth, tc.maxHeight, QualityMedium).Rect.Size(); got != image.Pt(tc.fitWidth, tc.fitHeight) {
			t.Errorf("fit %+v = %v", tc, got)
		}
		if got := fill(img, tc.maxWidth, tc.maxHeight, QualityLow).Rect.Size(); got != image.Pt(tc.maxWidth, tc.maxHeight) {
			t.Errorf("fill %+v = %v", tc, got)
		}
	}

	// Only the center is left.
	img := image.NewGray(image.Rect(0, 0, 30, 10))
	draw.Draw(img, image.Rect(10, 0, 20, 10), image.White, image.Point{}, draw.Src)
	for _, quality := range []Quality{QualityMedium, QualityLow} {
		got := fill(img, 5, 5, quality)
		for i, value := range got.Pix {
			if value != 255 {
				t.Fatalf("%v: value %d = %d", quality, i, value)
			}
		}
	}
}
