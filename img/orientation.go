package img

import (
	"bytes"
	"encoding/binary"
	"image"
)

// orientation returns the value of the EXIF tag of that name from the beginning
// of a JPEG file. It is 1 if there is none, which means that the image is upright.
func orientation(file []byte) int {
	const app1, startOfScan = 0xe1, 0xda

	data, ok := bytes.CutPrefix(file, []byte{0xff, 0xd8})
	for ok && len(data) >= 4 && data[0] == 0xff && data[1] != startOfScan {
		if data[1] == 0xff { // padding
			data = data[1:]
			continue
		}
		end := 2 + int(binary.BigEndian.Uint16(data[2:]))
		if end < 4 || end > len(data) {
			break
		}
		if exif, ok := bytes.CutPrefix(data[4:end], []byte("Exif\x00\x00")); ok && data[1] == app1 {
			return exifOrientation(exif)
		}
		data = data[end:]
	}
	return 1
}

func exifOrientation(exif []byte) int {
	const orientationTag, entrySize = 0x0112, 12

	var order binary.ByteOrder
	switch {
	case len(exif) < 8:
		return 1
	case bytes.HasPrefix(exif, []byte("II")):
		order = binary.LittleEndian
	case bytes.HasPrefix(exif, []byte("MM")):
		order = binary.BigEndian
	default:
		return 1
	}

	offset := uint64(order.Uint32(exif[4:]))
	if offset+2 > uint64(len(exif)) {
		return 1
	}
	directory := exif[offset:]
	entries := directory[2:]
	for range order.Uint16(directory) {
		if len(entries) < entrySize {
			break
		}
		if order.Uint16(entries) == orientationTag {
			if value := order.Uint16(entries[8:]); value >= 1 && value <= 8 {
				return int(value)
			}
			break
		}
		entries = entries[entrySize:]
	}
	return 1
}

// swapsSides tells whether an image of this orientation is lying on its side.
func swapsSides(orientation int) bool { return orientation >= 5 }

// upright turns an image that has the given orientation.
func upright(img *image.RGBA, orientation int) *image.RGBA {
	if orientation <= 1 {
		return img
	}

	w, h := img.Rect.Dx(), img.Rect.Dy()
	size := image.Rect(0, 0, w, h)
	if swapsSides(orientation) {
		size = image.Rect(0, 0, h, w)
	}
	turned := image.NewRGBA(size)
	for y := range size.Dy() {
		for x := range size.Dx() {
			var sx, sy int
			switch orientation {
			case 2:
				sx, sy = w-1-x, y
			case 3:
				sx, sy = w-1-x, h-1-y
			case 4:
				sx, sy = x, h-1-y
			case 5:
				sx, sy = y, x
			case 6:
				sx, sy = y, h-1-x
			case 7:
				sx, sy = w-1-y, h-1-x
			case 8:
				sx, sy = w-1-y, x
			}
			copy(turned.Pix[turned.PixOffset(x, y):][:4], img.Pix[img.PixOffset(sx, sy):][:4])
		}
	}
	return turned
}
