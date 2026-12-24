package img

import (
	"bytes"
	"context"
	"encoding/binary"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"testing"
)

// orientedJPEG returns an image with the given content and orientation.
func orientedJPEG(t *testing.T, img image.Image, order binary.AppendByteOrder, orientation uint16) []byte {
	t.Helper()

	exif := []byte("II*\x00")
	if order.String() == binary.BigEndian.String() {
		exif = []byte("MM\x00*")
	}
	exif = order.AppendUint32(exif, 8)
	exif = order.AppendUint16(exif, 2) // entries
	for _, entry := range [][2]uint16{{0x0100, 1}, {0x0112, orientation}} {
		exif = order.AppendUint16(exif, entry[0])
		exif = order.AppendUint16(exif, 3)
		exif = order.AppendUint32(exif, 1)
		exif = order.AppendUint16(exif, entry[1])
		exif = order.AppendUint16(exif, 0)
	}
	exif = order.AppendUint32(exif, 0)

	var file bytes.Buffer
	if err := jpeg.Encode(&file, img, &jpeg.Options{Quality: 100}); err != nil {
		t.Fatal(err)
	}
	segment := func(marker byte, content string) []byte {
		return append(binary.BigEndian.AppendUint16([]byte{0xff, marker}, uint16(len(content)+2)), content...)
	}
	return bytes.Join([][]byte{
		{0xff, 0xd8},
		segment(0xe0, "JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"),
		segment(0xe1, "http://ns.adobe.com/xap/1.0/\x00"),
		{0xff}, // padding
		segment(0xe1, "Exif\x00\x00"+string(exif)),
		file.Bytes()[2:],
	}, nil)
}

func TestResizeTurnsImages(t *testing.T) {
	red, green, blue, white := color.RGBA{255, 0, 0, 255}, color.RGBA{0, 255, 0, 255}, color.RGBA{0, 0, 255, 255}, color.RGBA{255, 255, 255, 255}

	// The corners as stored, from the top left clockwise, of an image that has
	// red, green, blue and white ones when it is upright.
	for orientation, stored := range map[uint16][4]color.RGBA{
		0: {red, green, blue, white}, // invalid
		1: {red, green, blue, white},
		2: {green, red, white, blue},
		3: {blue, white, red, green},
		4: {white, blue, green, red},
		5: {red, white, blue, green},
		6: {green, blue, white, red},
		7: {blue, green, red, white},
		8: {white, red, green, blue},
		9: {red, green, blue, white}, // invalid
	} {
		width, height := 640, 320
		if orientation >= 5 && orientation <= 8 {
			width, height = height, width
		}
		img := image.NewRGBA(image.Rect(0, 0, width, height))
		for i, corner := range []image.Rectangle{
			image.Rect(0, 0, width/2, height/2), image.Rect(width/2, 0, width, height/2),
			image.Rect(width/2, height/2, width, height), image.Rect(0, height/2, width/2, height),
		} {
			draw.Draw(img, corner, image.NewUniform(stored[i]), image.Point{}, draw.Src)
		}

		for _, order := range []binary.AppendByteOrder{binary.BigEndian, binary.LittleEndian} {
			file := orientedJPEG(t, img, order, orientation)
			for mode, size := range map[ResizeMode]image.Point{ResizeModeFit: {X: 160, Y: 80}, ResizeModeFill: {X: 160, Y: 120}} {
				var out bytes.Buffer
				err := New(1).Resize(context.Background(), bytes.NewReader(file), 160, 120, &out, WithMode(mode), WithFormat(FormatPng))
				if err != nil {
					t.Fatal(err)
				}
				got, _, err := image.Decode(&out)
				if err != nil {
					t.Fatal(err)
				}
				if got.Bounds().Size() != size {
					t.Errorf("orientation %d, %v: size = %v, want %v", orientation, mode, got.Bounds().Size(), size)
					continue
				}
				for i, want := range []color.RGBA{red, green, blue, white} {
					at := []image.Point{{20, 20}, {size.X - 20, 20}, {size.X - 20, size.Y - 20}, {20, size.Y - 20}}[i]
					r, g, b, _ := got.At(at.X, at.Y).RGBA()
					if near := func(a uint32, b uint8) bool { return max(int(a>>8), int(b))-min(int(a>>8), int(b)) < 10 }; !near(r, want.R) || !near(g, want.G) || !near(b, want.B) {
						t.Errorf("orientation %d, %v, %v: corner %d = %v, want %v", orientation, order, mode, i, got.At(at.X, at.Y), want)
					}
				}
			}
		}
	}
}

func TestOrientationOfInvalidFiles(t *testing.T) {
	for _, order := range []binary.AppendByteOrder{binary.BigEndian, binary.LittleEndian} {
		file := orientedJPEG(t, image.NewGray(image.Rect(0, 0, 8, 8)), order, 6)
		if got := orientation(file); got != 6 {
			t.Fatalf("orientation = %d, want 6", got)
		}
		// It must neither panic nor take forever, whatever is missing or wrong.
		for i := range 120 {
			_ = orientation(file[:i])
			for _, value := range []byte{0x00, 0x01, 0x7f, 0xff} {
				changed := bytes.Clone(file)
				changed[i] = value
				if got := orientation(changed); got < 1 || got > 8 {
					t.Errorf("byte %d = %#x: orientation = %d", i, value, got)
				}
			}
		}
	}
	for _, file := range []string{"", "\xff", "\xff\xd8", "\xff\xd8\xff\xff\xff\xff", "GIF89a", "\xff\xd8\xff\xe1\x00\x00\x00"} {
		if got := orientation([]byte(file)); got != 1 {
			t.Errorf("%q: orientation = %d, want 1", file, got)
		}
	}
}
