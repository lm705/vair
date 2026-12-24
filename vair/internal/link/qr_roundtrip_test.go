package link

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"strings"
	"testing"

	qrcode "github.com/skip2/go-qrcode"
)

// Encode a config and read it back. The decoder is what "Scan QR from file"
// runs, and that path only became reachable on Linux when the file half moved
// out of the Windows-only file — so it is worth a test that does not depend on
// which platform runs it.
func TestQRRoundTrip(t *testing.T) {
	const raw = "vless://3ad1d277-5715-4ca1-84db-5baea72f822d@example.org:443" +
		"?type=tcp&security=tls&encryption=none#%F0%9F%87%B1%F0%9F%87%B9%20Lithuania"

	url := QRDataURL(raw)
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(url, prefix) {
		t.Fatalf("QRDataURL returned %.40q", url)
	}
	png, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(url, prefix))
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}

	got, err := DecodeQR(bytes.NewReader(png))
	if err != nil {
		t.Fatalf("DecodeQR: %v", err)
	}
	if got != raw {
		t.Errorf("round trip changed the payload:\n got %q\nwant %q", got, raw)
	}
}

// Over-long input has no QR, and the caller must not be handed a data: URL that
// renders nothing.
func TestQRDataURLRefusesOverlong(t *testing.T) {
	if got := QRDataURL(strings.Repeat("x", QRMaxBytes+1)); got != "" {
		t.Errorf("expected an empty string for over-long input, got %.30q", got)
	}
}

// A configuration too long for Medium error correction still gets a code — at
// Low — and it reads back whole.
func TestQRFitsALongConfiguration(t *testing.T) {
	raw := "vair-json://" + strings.Repeat("eyJwcm90b2NvbCI6InZsZXNzIn0", 95) // ~2.6 KB
	url := QRDataURL(raw)
	if url == "" {
		t.Fatalf("no QR for %d bytes", len(raw))
	}
	png, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(url, "data:image/png;base64,"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeQR(bytes.NewReader(png))
	if err != nil || got != raw {
		t.Errorf("round trip of %d bytes: err %v, same %v", len(raw), err, got == raw)
	}
}

// A small code on a large screen is found: the downscales alone missed sizes
// whose modules a whole-number factor blurs (207px on 4K, 138px at 2560x1440).
func TestASmallQROnALargeScreenIsFound(t *testing.T) {
	payload := strings.Repeat("vair-qr-size-check-", 12)
	for _, tc := range []struct{ w, h, px int }{
		{3840, 2160, 3}, {2560, 1440, 2}, {3840, 2160, 2}, {5760, 1080, 3}, {1920, 1080, 3},
	} {
		q, err := qrcode.New(payload, qrcode.Medium)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := q.PNG(-tc.px)
		src, _ := png.Decode(bytes.NewReader(b))
		screen := image.NewRGBA(image.Rect(0, 0, tc.w, tc.h))
		draw.Draw(screen, screen.Bounds(), &image.Uniform{color.RGBA{30, 30, 30, 255}}, image.Point{}, draw.Src)
		at := image.Pt(tc.w/3, tc.h/3)
		draw.Draw(screen, src.Bounds().Add(at), src, image.Point{}, draw.Src)
		if got, err := decodeQRImage(screen); got != payload {
			t.Errorf("%dx%d, %dpx code: not found (%v)", tc.w, tc.h, src.Bounds().Dx(), err)
		}
	}
}

// A file that only claims to be enormous is not opened.
func TestQRTooLargeIsRefused(t *testing.T) {
	head := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x01\x86\xa0\x00\x01\x86\xa0\x08\x02\x00\x00\x00")
	head = binary.BigEndian.AppendUint32(head, crc32.ChecksumIEEE(head[12:]))
	_, err := DecodeQR(bytes.NewReader(head))
	if err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("a picture of 100000×100000: %v", err)
	}
}
