package img

import (
	"image"
	"image/draw"

	xdraw "golang.org/x/image/draw"
)

// fit returns img, scaled down to at most the given size.
func fit(img image.Image, width, height int, quality Quality) *image.RGBA {
	src := img.Bounds()
	w, h := src.Dx(), src.Dy()
	switch {
	case w <= width && h <= height:
		width, height = w, h
	case w*height > width*h:
		height = max(1, width*h/w)
	default:
		width = max(1, height*w/h)
	}
	return scale(img, src, width, height, quality)
}

// fill returns the center of img, scaled to exactly the given size.
func fill(img image.Image, width, height int, quality Quality) *image.RGBA {
	src := img.Bounds()
	w, h := src.Dx(), src.Dy()
	if w*height > width*h {
		w = max(1, width*h/height)
	} else {
		h = max(1, height*w/width)
	}
	src.Min = src.Min.Add(image.Pt((src.Dx()-w)/2, (src.Dy()-h)/2))
	src.Max = src.Min.Add(image.Pt(w, h))
	return scale(img, src, width, height, quality)
}

func scale(img image.Image, src image.Rectangle, width, height int, quality Quality) *image.RGBA {
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	switch quality {
	case QualityHigh:
		xdraw.CatmullRom.Scale(dst, dst.Bounds(), img, src, draw.Src, nil)
	case QualityLow:
		xdraw.NearestNeighbor.Scale(dst, dst.Bounds(), img, src, draw.Src, nil)
	default:
		scaleAverage(dst, img, src)
	}
	return dst
}

// scaleAverage scales an image such that each pixel is the average of those that
// it is made of. Unlike the scalers of x/image, it only needs memory for a single
// row in addition to the images.
func scaleAverage(dst *image.RGBA, img image.Image, src image.Rectangle) {
	width, height := dst.Rect.Dx(), dst.Rect.Dy()
	row := image.NewRGBA(image.Rect(0, 0, src.Dx(), 1))
	sums := make([]uint64, 4*width)

	columns := make([]int, width+1)
	for x := range columns {
		columns[x] = sourceStart(x, src.Dx(), width)
	}

	for y := range height {
		clear(sums)
		top := sourceStart(y, src.Dy(), height)
		bottom := max(top+1, sourceStart(y+1, src.Dy(), height))
		for sy := top; sy < bottom; sy++ {
			draw.Draw(row, row.Rect, img, src.Min.Add(image.Pt(0, sy)), draw.Src)
			for x := range width {
				left := columns[x]
				right := max(left+1, columns[x+1])
				sum := sums[4*x : 4*x+4 : 4*x+4]
				for pix := row.Pix[4*left : 4*right]; len(pix) >= 4; pix = pix[4:] {
					sum[0] += uint64(pix[0])
					sum[1] += uint64(pix[1])
					sum[2] += uint64(pix[2])
					sum[3] += uint64(pix[3])
				}
			}
		}

		out := dst.Pix[dst.PixOffset(0, y):]
		for x := range width {
			count := uint64((bottom - top) * max(1, columns[x+1]-columns[x]))
			for i := 4 * x; i < 4*x+4; i++ {
				out[i] = uint8((sums[i] + count/2) / count)
			}
		}
	}
}

// sourceStart returns the first pixel that belongs to pixel i if size of them are
// scaled to scaled. If there are fewer than that, it is the closest one.
func sourceStart(i, size, scaled int) int {
	if size < scaled {
		return min((2*i+1)*size/(2*scaled), size-1)
	}
	return (2*i*size + scaled) / (2 * scaled)
}
