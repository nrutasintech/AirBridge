package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/jpeg"
	"image/png"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
)

const (
	ippPort       = 631
	webPort       = 8631
	mdnsAddr      = "224.0.0.251:5353"
	appVersion    = "1.2.2"
	configFileRel = "airbridge_config.json"
)

type PrinterConfig struct {
	WindowsName string `json:"windows_name"`
	AirName     string `json:"air_name"`
	Enabled     bool   `json:"enabled"`
	UUID        string `json:"uuid"`
}

type SecurityConfig struct {
	Paused          bool     `json:"paused"`
	WiFiLockEnabled bool     `json:"wifi_lock_enabled"`
	AllowedSSIDs    []string `json:"allowed_ssids"`
	AllowedIPs      []string `json:"allowed_ips"`
	MaxJobMB        int      `json:"max_job_mb"`
}

type AppConfig struct {
	Printers []PrinterConfig `json:"printers"`
	Security SecurityConfig  `json:"security"`
}

type JobRecord struct {
	ID       int    `json:"id"`
	Time     string `json:"time"`
	Printer  string `json:"printer"`
	Format   string `json:"format"`
	Pages    int    `json:"pages"`
	Status   string `json:"status"`
	ClientIP string `json:"client_ip"`
}

type BridgeState struct {
	mu           sync.RWMutex
	Config       AppConfig
	ActiveIPs    []string
	CurrentSSID  string
	Broadcasting bool
	BlockReason  string
	HostName     string
	LastRefresh  string
	Jobs         []JobRecord
	NextJobID    int
	Logs         []string
	forceAnnCh   chan struct{}
	goodbyeCh    chan struct{}
}

var state = &BridgeState{
	NextJobID:  1,
	forceAnnCh: make(chan struct{}, 4),
	goodbyeCh:  make(chan struct{}, 4),
}

func (s *BridgeState) addLog(msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), msg)
	log.Println(line)
	s.Logs = append(s.Logs, line)
	if len(s.Logs) > 100 {
		s.Logs = s.Logs[len(s.Logs)-100:]
	}
}

func dataDir() string {
	if runtime.GOOS == "windows" {
		pd := os.Getenv("ProgramData")
		if pd != "" {
			dir := filepath.Join(pd, "AirBridge")
			if os.MkdirAll(dir, 0755) == nil {
				return dir
			}
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(exe)
}

func configPath() string {
	return filepath.Join(dataDir(), configFileRel)
}

func deterministicUUID(name string) string {
	h := sha256.Sum256([]byte("airbridge-printer:" + strings.ToLower(strings.TrimSpace(name))))
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func getCurrentWindowsSSID() string {
	if runtime.GOOS != "windows" {
		return "HomeWiFi"
	}
	cmd := exec.Command("netsh", "wlan", "show", "interfaces")
	hideConsoleWindow(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		if strings.HasPrefix(line, "SSID") && !strings.HasPrefix(line, "BSSID") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				ssid := strings.TrimSpace(parts[1])
				if ssid != "" {
					return ssid
				}
			}
		}
	}
	return ""
}

func evaluateBroadcastAllowed(activeIPs []string, currentSSID string) (bool, string) {
	state.mu.RLock()
	sec := state.Config.Security
	state.mu.RUnlock()

	if sec.Paused {
		return false, "Paused manually from Control Panel"
	}
	if len(activeIPs) == 0 {
		return false, "Wi-Fi / Network disconnected — waiting to auto-reconnect"
	}
	if sec.WiFiLockEnabled {
		if currentSSID == "" {
			return false, "Approved Wi-Fi Lock is ON, but no Wi-Fi network name (SSID) is connected"
		}
		matched := false
		for _, allowed := range sec.AllowedSSIDs {
			if strings.EqualFold(strings.TrimSpace(allowed), strings.TrimSpace(currentSSID)) {
				matched = true
				break
			}
		}
		if !matched {
			return false, fmt.Sprintf("Blocked untrusted Wi-Fi \"%s\" (not in Approved Wi-Fi list)", currentSSID)
		}
	}
	return true, ""
}

func isClientIPAllowed(remoteAddr string) (bool, string) {
	ipStr := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		ipStr = h
	}
	if ipStr == "127.0.0.1" || ipStr == "::1" {
		return true, ipStr
	}

	state.mu.RLock()
	sec := state.Config.Security
	broadcasting := state.Broadcasting
	reason := state.BlockReason
	state.mu.RUnlock()

	if !broadcasting {
		if reason == "" {
			reason = "AirBridge is currently paused or on an unapproved Wi-Fi"
		}
		return false, reason
	}

	parsed := net.ParseIP(ipStr)
	if parsed != nil && !parsed.IsPrivate() && !parsed.IsLoopback() {
		return false, "Rejected non-local IP address: " + ipStr
	}

	var cleanList []string
	for _, entry := range sec.AllowedIPs {
		t := strings.TrimSpace(entry)
		if t != "" {
			cleanList = append(cleanList, t)
		}
	}
	if len(cleanList) > 0 {
		for _, allowed := range cleanList {
			if allowed == ipStr {
				return true, ipStr
			}
		}
		return false, fmt.Sprintf("Device IP %s is not in your Allowed iPhone IP whitelist", ipStr)
	}
	return true, ipStr
}

var (
	modWinspool        = syscall.NewLazyDLL("winspool.drv")
	procEnumPrintersW  = modWinspool.NewProc("EnumPrintersW")
	modGdi32           = syscall.NewLazyDLL("gdi32.dll")
	procCreateDCW      = modGdi32.NewProc("CreateDCW")
	procDeleteDC       = modGdi32.NewProc("DeleteDC")
	procGetDeviceCaps  = modGdi32.NewProc("GetDeviceCaps")
	procStartDocW      = modGdi32.NewProc("StartDocW")
	procEndDoc         = modGdi32.NewProc("EndDoc")
	procStartPage      = modGdi32.NewProc("StartPage")
	procEndPage        = modGdi32.NewProc("EndPage")
	procStretchDIBits  = modGdi32.NewProc("StretchDIBits")
	procSetStretchMode = modGdi32.NewProc("SetStretchBltMode")
)

type printerInfo4W struct {
	PrinterName *uint16
	ServerName  *uint16
	Attributes  uint32
}

type docInfoW struct {
	CbSize   uint32
	DocName  *uint16
	Output   *uint16
	Datatype *uint16
	FwType   uint32
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

func enumerateWindowsPrinters() []string {
	if runtime.GOOS != "windows" {
		return []string{"Demo Virtual Printer"}
	}
	const flags = 0x00000002 | 0x00000004
	var needed, returned uint32
	procEnumPrintersW.Call(flags, 0, 4, 0, 0, uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if needed == 0 {
		return nil
	}
	buf := make([]byte, needed)
	r1, _, _ := procEnumPrintersW.Call(flags, 0, 4, uintptr(unsafe.Pointer(&buf[0])), uintptr(needed), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if r1 == 0 || returned == 0 {
		return nil
	}
	entrySize := unsafe.Sizeof(printerInfo4W{})
	var names []string
	for i := uint32(0); i < returned; i++ {
		info := (*printerInfo4W)(unsafe.Pointer(&buf[uintptr(i)*entrySize]))
		if info.PrinterName != nil {
			name := syscall.UTF16ToString((*[1024]uint16)(unsafe.Pointer(info.PrinterName))[:])
			if name != "" {
				names = append(names, name)
			}
		}
	}
	return names
}

func syncPrintersWithWindows() {
	winPrinters := enumerateWindowsPrinters()
	state.mu.Lock()
	defer state.mu.Unlock()

	existing := make(map[string]PrinterConfig)
	for _, p := range state.Config.Printers {
		existing[p.WindowsName] = p
	}

	var updated []PrinterConfig
	for _, wp := range winPrinters {
		if cfg, ok := existing[wp]; ok {
			if cfg.UUID == "" {
				cfg.UUID = deterministicUUID(wp)
			}
			updated = append(updated, cfg)
		} else {
			lower := strings.ToLower(wp)
			isVirtual := strings.Contains(lower, "onenote") ||
				strings.Contains(lower, "xps") ||
				strings.Contains(lower, "fax") ||
				strings.Contains(lower, "print to pdf")
			updated = append(updated, PrinterConfig{
				WindowsName: wp,
				AirName:     wp,
				Enabled:     !isVirtual,
				UUID:        deterministicUUID(wp),
			})
		}
	}
	state.Config.Printers = updated
	saveConfigLocked()
}

func loadConfig() {
	firstRun := false
	data, err := os.ReadFile(configPath())
	if err == nil {
		var cfg AppConfig
		if json.Unmarshal(data, &cfg) == nil {
			state.mu.Lock()
			state.Config = cfg
			state.mu.Unlock()
		} else {
			firstRun = true
		}
	} else {
		firstRun = true
	}

	if firstRun {
		ssid := getCurrentWindowsSSID()
		state.mu.Lock()
		state.Config.Security = SecurityConfig{
			Paused:          false,
			WiFiLockEnabled: ssid != "",
			AllowedSSIDs:    []string{},
			AllowedIPs:      []string{},
			MaxJobMB:        50,
		}
		if ssid != "" {
			state.Config.Security.AllowedSSIDs = []string{ssid}
		}
		state.mu.Unlock()
	} else {
		state.mu.Lock()
		if state.Config.Security.MaxJobMB <= 0 {
			state.Config.Security.MaxJobMB = 50
		}
		state.mu.Unlock()
	}

	syncPrintersWithWindows()
}

func saveConfigLocked() {
	data, err := json.MarshalIndent(state.Config, "", "  ")
	if err == nil {
		_ = os.WriteFile(configPath(), data, 0644)
	}
}

func printImagesToWindowsPrinter(printerName, docTitle string, pages []image.Image) error {
	if len(pages) == 0 {
		return fmt.Errorf("no pages to print")
	}
	driverPtr, _ := syscall.UTF16PtrFromString("WINSPOOL")
	printerPtr, _ := syscall.UTF16PtrFromString(printerName)
	hdc, _, err := procCreateDCW.Call(
		uintptr(unsafe.Pointer(driverPtr)),
		uintptr(unsafe.Pointer(printerPtr)),
		0, 0,
	)
	if hdc == 0 {
		return fmt.Errorf("CreateDCW failed for %s: %v", printerName, err)
	}
	defer procDeleteDC.Call(hdc)

	procSetStretchMode.Call(hdc, 4)

	pageW, _, _ := procGetDeviceCaps.Call(hdc, 8)
	pageH, _, _ := procGetDeviceCaps.Call(hdc, 10)
	if pageW == 0 || pageH == 0 {
		pageW, pageH = 4800, 6600
	}

	docNamePtr, _ := syscall.UTF16PtrFromString(docTitle)
	di := docInfoW{
		CbSize:  uint32(unsafe.Sizeof(docInfoW{})),
		DocName: docNamePtr,
	}
	jobID, _, err := procStartDocW.Call(hdc, uintptr(unsafe.Pointer(&di)))
	if int32(jobID) <= 0 {
		return fmt.Errorf("StartDocW failed: %v", err)
	}
	defer procEndDoc.Call(hdc)

	for _, img := range pages {
		procStartPage.Call(hdc)
		bounds := img.Bounds()
		w := bounds.Dx()
		h := bounds.Dy()
		if w <= 0 || h <= 0 {
			procEndPage.Call(hdc)
			continue
		}

		bgra := make([]byte, w*h*4)
		idx := 0
		for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
			for x := bounds.Min.X; x < bounds.Max.X; x++ {
				r, g, b, a := img.At(x, y).RGBA()
				alpha := float64(a) / 65535.0
				rr := uint8((float64(r>>8)*alpha + 255.0*(1.0-alpha)))
				gg := uint8((float64(g>>8)*alpha + 255.0*(1.0-alpha)))
				bb := uint8((float64(b>>8)*alpha + 255.0*(1.0-alpha)))
				bgra[idx] = bb
				bgra[idx+1] = gg
				bgra[idx+2] = rr
				bgra[idx+3] = 255
				idx += 4
			}
		}

		scaleX := float64(pageW) / float64(w)
		scaleY := float64(pageH) / float64(h)
		scale := scaleX
		if scaleY < scale {
			scale = scaleY
		}
		dstW := int(float64(w) * scale)
		dstH := int(float64(h) * scale)
		dstX := (int(pageW) - dstW) / 2
		dstY := (int(pageH) - dstH) / 2

		bmi := bitmapInfoHeader{
			BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
			BiWidth:       int32(w),
			BiHeight:      -int32(h),
			BiPlanes:      1,
			BiBitCount:    32,
			BiCompression: 0,
		}

		procStretchDIBits.Call(
			hdc,
			uintptr(dstX), uintptr(dstY), uintptr(dstW), uintptr(dstH),
			0, 0, uintptr(w), uintptr(h),
			uintptr(unsafe.Pointer(&bgra[0])),
			uintptr(unsafe.Pointer(&bmi)),
			0,
			0x00CC0020,
		)
		procEndPage.Call(hdc)
	}
	return nil
}

func decodeAppleURF(data []byte) ([]image.Image, error) {
	if len(data) < 12 || string(data[:8]) != "UNIRAST\x00" {
		return nil, fmt.Errorf("invalid URF header")
	}
	pageCount := int(binary.BigEndian.Uint32(data[8:12]))
	offset := 12
	var pages []image.Image

	for p := 0; p < pageCount && offset+32 <= len(data); p++ {
		bpp := int(data[offset])
		colorspace := int(data[offset+1])
		width := int(binary.BigEndian.Uint32(data[offset+12 : offset+16]))
		height := int(binary.BigEndian.Uint32(data[offset+16 : offset+20]))
		offset += 32

		if width <= 0 || height <= 0 || width > 20000 || height > 20000 {
			return nil, fmt.Errorf("invalid URF page dimensions %dx%d", width, height)
		}
		bytesPerPixel := bpp / 8
		if bytesPerPixel < 1 {
			bytesPerPixel = 1
		}

		img := image.NewRGBA(image.Rect(0, 0, width, height))
		y := 0
		for y < height && offset < len(data) {
			lineRepeat := int(data[offset]) + 1
			offset++
			row := make([]color.RGBA, width)
			x := 0
			for x < width && offset < len(data) {
				code := int8(data[offset])
				offset++
				if code == -128 {
					continue
				}
				if code >= 0 {
					count := int(code) + 1
					if offset+bytesPerPixel > len(data) {
						break
					}
					c := parseURFPixel(data[offset:offset+bytesPerPixel], colorspace)
					offset += bytesPerPixel
					for i := 0; i < count && x < width; i++ {
						row[x] = c
						x++
					}
				} else {
					count := -int(code) + 1
					for i := 0; i < count && x < width; i++ {
						if offset+bytesPerPixel > len(data) {
							break
						}
						row[x] = parseURFPixel(data[offset:offset+bytesPerPixel], colorspace)
						offset += bytesPerPixel
						x++
					}
				}
			}
			for r := 0; r < lineRepeat && y < height; r++ {
				for px := 0; px < width; px++ {
					img.SetRGBA(px, y, row[px])
				}
				y++
			}
		}
		pages = append(pages, img)
	}
	return pages, nil
}

func parseURFPixel(px []byte, colorspace int) color.RGBA {
	if len(px) == 1 {
		v := px[0]
		return color.RGBA{R: v, G: v, B: v, A: 255}
	}
	if len(px) >= 3 {
		if colorspace == 4 && len(px) >= 4 {
			c, m, y, k := float64(px[0])/255.0, float64(px[1])/255.0, float64(px[2])/255.0, float64(px[3])/255.0
			r := uint8(255.0 * (1.0 - c) * (1.0 - k))
			g := uint8(255.0 * (1.0 - m) * (1.0 - k))
			b := uint8(255.0 * (1.0 - y) * (1.0 - k))
			return color.RGBA{R: r, G: g, B: b, A: 255}
		}
		return color.RGBA{R: px[0], G: px[1], B: px[2], A: 255}
	}
	return color.RGBA{R: 255, G: 255, B: 255, A: 255}
}

func renderPDFViaWindowsWinRT(pdfData []byte) ([]image.Image, error) {
	tmpDir, err := os.MkdirTemp("", "airbridge_pdf_*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	pdfPath := filepath.Join(tmpDir, "input.pdf")
	if err := os.WriteFile(pdfPath, pdfData, 0600); err != nil {
		return nil, err
	}

	psPath := filepath.Join(tmpDir, "render_pdf.ps1")
	psBytes := []byte{
		0x24, 0x45, 0x72, 0x72, 0x6f, 0x72, 0x41, 0x63, 0x74, 0x69, 0x6f, 0x6e, 0x50, 0x72, 0x65, 0x66,
		0x65, 0x72, 0x65, 0x6e, 0x63, 0x65, 0x20, 0x3d, 0x20, 0x27, 0x53, 0x74, 0x6f, 0x70, 0x27, 0x0a,
		0x70, 0x61, 0x72, 0x61, 0x6d, 0x28, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x5b, 0x50, 0x61, 0x72, 0x61,
		0x6d, 0x65, 0x74, 0x65, 0x72, 0x28, 0x4d, 0x61, 0x6e, 0x64, 0x61, 0x74, 0x6f, 0x72, 0x79, 0x3d,
		0x24, 0x74, 0x72, 0x75, 0x65, 0x29, 0x5d, 0x5b, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x5d, 0x24,
		0x50, 0x64, 0x66, 0x50, 0x61, 0x74, 0x68, 0x2c, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x5b, 0x50, 0x61,
		0x72, 0x61, 0x6d, 0x65, 0x74, 0x65, 0x72, 0x28, 0x4d, 0x61, 0x6e, 0x64, 0x61, 0x74, 0x6f, 0x72,
		0x79, 0x3d, 0x24, 0x74, 0x72, 0x75, 0x65, 0x29, 0x5d, 0x5b, 0x73, 0x74, 0x72, 0x69, 0x6e, 0x67,
		0x5d, 0x24, 0x4f, 0x75, 0x74, 0x44, 0x69, 0x72, 0x0a, 0x29, 0x0a, 0x0a, 0x41, 0x64, 0x64, 0x2d,
		0x54, 0x79, 0x70, 0x65, 0x20, 0x2d, 0x41, 0x73, 0x73, 0x65, 0x6d, 0x62, 0x6c, 0x79, 0x4e, 0x61,
		0x6d, 0x65, 0x20, 0x53, 0x79, 0x73, 0x74, 0x65, 0x6d, 0x2e, 0x52, 0x75, 0x6e, 0x74, 0x69, 0x6d,
		0x65, 0x2e, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x52, 0x75, 0x6e, 0x74, 0x69, 0x6d, 0x65,
		0x0a, 0x24, 0x6e, 0x75, 0x6c, 0x6c, 0x20, 0x3d, 0x20, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77,
		0x73, 0x2e, 0x44, 0x61, 0x74, 0x61, 0x2e, 0x50, 0x64, 0x66, 0x2e, 0x50, 0x64, 0x66, 0x44, 0x6f,
		0x63, 0x75, 0x6d, 0x65, 0x6e, 0x74, 0x2c, 0x20, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e,
		0x44, 0x61, 0x74, 0x61, 0x2e, 0x50, 0x64, 0x66, 0x2c, 0x20, 0x43, 0x6f, 0x6e, 0x74, 0x65, 0x6e,
		0x74, 0x54, 0x79, 0x70, 0x65, 0x3d, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x52, 0x75, 0x6e,
		0x74, 0x69, 0x6d, 0x65, 0x5d, 0x0a, 0x24, 0x6e, 0x75, 0x6c, 0x6c, 0x20, 0x3d, 0x20, 0x5b, 0x57,
		0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x2e, 0x53,
		0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x46, 0x69, 0x6c, 0x65, 0x2c, 0x20, 0x57, 0x69, 0x6e, 0x64,
		0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x2c, 0x20, 0x43, 0x6f, 0x6e,
		0x74, 0x65, 0x6e, 0x74, 0x54, 0x79, 0x70, 0x65, 0x3d, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73,
		0x52, 0x75, 0x6e, 0x74, 0x69, 0x6d, 0x65, 0x5d, 0x0a, 0x24, 0x6e, 0x75, 0x6c, 0x6c, 0x20, 0x3d,
		0x20, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67,
		0x65, 0x2e, 0x53, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x73, 0x2e, 0x52, 0x61, 0x6e, 0x64, 0x6f, 0x6d,
		0x41, 0x63, 0x63, 0x65, 0x73, 0x73, 0x53, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x2c, 0x20, 0x57, 0x69,
		0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x2e, 0x53, 0x74,
		0x72, 0x65, 0x61, 0x6d, 0x73, 0x2c, 0x20, 0x43, 0x6f, 0x6e, 0x74, 0x65, 0x6e, 0x74, 0x54, 0x79,
		0x70, 0x65, 0x3d, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x52, 0x75, 0x6e, 0x74, 0x69, 0x6d,
		0x65, 0x5d, 0x0a, 0x0a, 0x24, 0x6f, 0x70, 0x4d, 0x65, 0x74, 0x68, 0x6f, 0x64, 0x20, 0x3d, 0x20,
		0x5b, 0x53, 0x79, 0x73, 0x74, 0x65, 0x6d, 0x2e, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x52,
		0x75, 0x6e, 0x74, 0x69, 0x6d, 0x65, 0x53, 0x79, 0x73, 0x74, 0x65, 0x6d, 0x45, 0x78, 0x74, 0x65,
		0x6e, 0x73, 0x69, 0x6f, 0x6e, 0x73, 0x5d, 0x2e, 0x47, 0x65, 0x74, 0x4d, 0x65, 0x74, 0x68, 0x6f,
		0x64, 0x73, 0x28, 0x29, 0x20, 0x7c, 0x20, 0x57, 0x68, 0x65, 0x72, 0x65, 0x2d, 0x4f, 0x62, 0x6a,
		0x65, 0x63, 0x74, 0x20, 0x7b, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x5f, 0x2e, 0x4e, 0x61, 0x6d,
		0x65, 0x20, 0x2d, 0x65, 0x71, 0x20, 0x27, 0x41, 0x73, 0x54, 0x61, 0x73, 0x6b, 0x27, 0x20, 0x2d,
		0x61, 0x6e, 0x64, 0x20, 0x24, 0x5f, 0x2e, 0x47, 0x65, 0x74, 0x50, 0x61, 0x72, 0x61, 0x6d, 0x65,
		0x74, 0x65, 0x72, 0x73, 0x28, 0x29, 0x2e, 0x43, 0x6f, 0x75, 0x6e, 0x74, 0x20, 0x2d, 0x65, 0x71,
		0x20, 0x31, 0x20, 0x2d, 0x61, 0x6e, 0x64, 0x20, 0x24, 0x5f, 0x2e, 0x47, 0x65, 0x74, 0x50, 0x61,
		0x72, 0x61, 0x6d, 0x65, 0x74, 0x65, 0x72, 0x73, 0x28, 0x29, 0x5b, 0x30, 0x5d, 0x2e, 0x50, 0x61,
		0x72, 0x61, 0x6d, 0x65, 0x74, 0x65, 0x72, 0x54, 0x79, 0x70, 0x65, 0x2e, 0x4e, 0x61, 0x6d, 0x65,
		0x20, 0x2d, 0x65, 0x71, 0x20, 0x27, 0x49, 0x41, 0x73, 0x79, 0x6e, 0x63, 0x4f, 0x70, 0x65, 0x72,
		0x61, 0x74, 0x69, 0x6f, 0x6e, 0x60, 0x31, 0x27, 0x0a, 0x7d, 0x20, 0x7c, 0x20, 0x53, 0x65, 0x6c,
		0x65, 0x63, 0x74, 0x2d, 0x4f, 0x62, 0x6a, 0x65, 0x63, 0x74, 0x20, 0x2d, 0x46, 0x69, 0x72, 0x73,
		0x74, 0x20, 0x31, 0x0a, 0x0a, 0x24, 0x61, 0x63, 0x74, 0x4d, 0x65, 0x74, 0x68, 0x6f, 0x64, 0x20,
		0x3d, 0x20, 0x5b, 0x53, 0x79, 0x73, 0x74, 0x65, 0x6d, 0x2e, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77,
		0x73, 0x52, 0x75, 0x6e, 0x74, 0x69, 0x6d, 0x65, 0x53, 0x79, 0x73, 0x74, 0x65, 0x6d, 0x45, 0x78,
		0x74, 0x65, 0x6e, 0x73, 0x69, 0x6f, 0x6e, 0x73, 0x5d, 0x2e, 0x47, 0x65, 0x74, 0x4d, 0x65, 0x74,
		0x68, 0x6f, 0x64, 0x73, 0x28, 0x29, 0x20, 0x7c, 0x20, 0x57, 0x68, 0x65, 0x72, 0x65, 0x2d, 0x4f,
		0x62, 0x6a, 0x65, 0x63, 0x74, 0x20, 0x7b, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x5f, 0x2e, 0x4e,
		0x61, 0x6d, 0x65, 0x20, 0x2d, 0x65, 0x71, 0x20, 0x27, 0x41, 0x73, 0x54, 0x61, 0x73, 0x6b, 0x27,
		0x20, 0x2d, 0x61, 0x6e, 0x64, 0x20, 0x24, 0x5f, 0x2e, 0x47, 0x65, 0x74, 0x50, 0x61, 0x72, 0x61,
		0x6d, 0x65, 0x74, 0x65, 0x72, 0x73, 0x28, 0x29, 0x2e, 0x43, 0x6f, 0x75, 0x6e, 0x74, 0x20, 0x2d,
		0x65, 0x71, 0x20, 0x31, 0x20, 0x2d, 0x61, 0x6e, 0x64, 0x20, 0x24, 0x5f, 0x2e, 0x47, 0x65, 0x74,
		0x50, 0x61, 0x72, 0x61, 0x6d, 0x65, 0x74, 0x65, 0x72, 0x73, 0x28, 0x29, 0x5b, 0x30, 0x5d, 0x2e,
		0x50, 0x61, 0x72, 0x61, 0x6d, 0x65, 0x74, 0x65, 0x72, 0x54, 0x79, 0x70, 0x65, 0x2e, 0x4e, 0x61,
		0x6d, 0x65, 0x20, 0x2d, 0x65, 0x71, 0x20, 0x27, 0x49, 0x41, 0x73, 0x79, 0x6e, 0x63, 0x41, 0x63,
		0x74, 0x69, 0x6f, 0x6e, 0x27, 0x0a, 0x7d, 0x20, 0x7c, 0x20, 0x53, 0x65, 0x6c, 0x65, 0x63, 0x74,
		0x2d, 0x4f, 0x62, 0x6a, 0x65, 0x63, 0x74, 0x20, 0x2d, 0x46, 0x69, 0x72, 0x73, 0x74, 0x20, 0x31,
		0x0a, 0x0a, 0x66, 0x75, 0x6e, 0x63, 0x74, 0x69, 0x6f, 0x6e, 0x20, 0x41, 0x77, 0x61, 0x69, 0x74,
		0x2d, 0x4f, 0x70, 0x20, 0x7b, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x70, 0x61, 0x72, 0x61, 0x6d, 0x28,
		0x24, 0x57, 0x69, 0x6e, 0x52, 0x74, 0x54, 0x61, 0x73, 0x6b, 0x2c, 0x20, 0x24, 0x52, 0x65, 0x73,
		0x75, 0x6c, 0x74, 0x54, 0x79, 0x70, 0x65, 0x29, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x67, 0x65,
		0x6e, 0x65, 0x72, 0x69, 0x63, 0x20, 0x3d, 0x20, 0x24, 0x6f, 0x70, 0x4d, 0x65, 0x74, 0x68, 0x6f,
		0x64, 0x2e, 0x4d, 0x61, 0x6b, 0x65, 0x47, 0x65, 0x6e, 0x65, 0x72, 0x69, 0x63, 0x4d, 0x65, 0x74,
		0x68, 0x6f, 0x64, 0x28, 0x24, 0x52, 0x65, 0x73, 0x75, 0x6c, 0x74, 0x54, 0x79, 0x70, 0x65, 0x29,
		0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x74, 0x61, 0x73, 0x6b, 0x20, 0x3d, 0x20, 0x24, 0x67, 0x65,
		0x6e, 0x65, 0x72, 0x69, 0x63, 0x2e, 0x49, 0x6e, 0x76, 0x6f, 0x6b, 0x65, 0x28, 0x24, 0x6e, 0x75,
		0x6c, 0x6c, 0x2c, 0x20, 0x40, 0x28, 0x24, 0x57, 0x69, 0x6e, 0x52, 0x74, 0x54, 0x61, 0x73, 0x6b,
		0x29, 0x29, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x74, 0x61, 0x73, 0x6b, 0x2e, 0x57, 0x61, 0x69,
		0x74, 0x28, 0x2d, 0x31, 0x29, 0x20, 0x7c, 0x20, 0x4f, 0x75, 0x74, 0x2d, 0x4e, 0x75, 0x6c, 0x6c,
		0x0a, 0x20, 0x20, 0x20, 0x20, 0x72, 0x65, 0x74, 0x75, 0x72, 0x6e, 0x20, 0x24, 0x74, 0x61, 0x73,
		0x6b, 0x2e, 0x52, 0x65, 0x73, 0x75, 0x6c, 0x74, 0x0a, 0x7d, 0x0a, 0x0a, 0x66, 0x75, 0x6e, 0x63,
		0x74, 0x69, 0x6f, 0x6e, 0x20, 0x41, 0x77, 0x61, 0x69, 0x74, 0x2d, 0x41, 0x63, 0x74, 0x69, 0x6f,
		0x6e, 0x20, 0x7b, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x70, 0x61, 0x72, 0x61, 0x6d, 0x28, 0x24, 0x57,
		0x69, 0x6e, 0x52, 0x74, 0x41, 0x63, 0x74, 0x69, 0x6f, 0x6e, 0x29, 0x0a, 0x20, 0x20, 0x20, 0x20,
		0x24, 0x74, 0x61, 0x73, 0x6b, 0x20, 0x3d, 0x20, 0x24, 0x61, 0x63, 0x74, 0x4d, 0x65, 0x74, 0x68,
		0x6f, 0x64, 0x2e, 0x49, 0x6e, 0x76, 0x6f, 0x6b, 0x65, 0x28, 0x24, 0x6e, 0x75, 0x6c, 0x6c, 0x2c,
		0x20, 0x40, 0x28, 0x24, 0x57, 0x69, 0x6e, 0x52, 0x74, 0x41, 0x63, 0x74, 0x69, 0x6f, 0x6e, 0x29,
		0x29, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x74, 0x61, 0x73, 0x6b, 0x2e, 0x57, 0x61, 0x69, 0x74,
		0x28, 0x2d, 0x31, 0x29, 0x20, 0x7c, 0x20, 0x4f, 0x75, 0x74, 0x2d, 0x4e, 0x75, 0x6c, 0x6c, 0x0a,
		0x7d, 0x0a, 0x0a, 0x24, 0x66, 0x69, 0x6c, 0x65, 0x20, 0x3d, 0x20, 0x41, 0x77, 0x61, 0x69, 0x74,
		0x2d, 0x4f, 0x70, 0x20, 0x28, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74,
		0x6f, 0x72, 0x61, 0x67, 0x65, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x46, 0x69, 0x6c,
		0x65, 0x5d, 0x3a, 0x3a, 0x47, 0x65, 0x74, 0x46, 0x69, 0x6c, 0x65, 0x46, 0x72, 0x6f, 0x6d, 0x50,
		0x61, 0x74, 0x68, 0x41, 0x73, 0x79, 0x6e, 0x63, 0x28, 0x24, 0x50, 0x64, 0x66, 0x50, 0x61, 0x74,
		0x68, 0x29, 0x29, 0x20, 0x28, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74,
		0x6f, 0x72, 0x61, 0x67, 0x65, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x46, 0x69, 0x6c,
		0x65, 0x5d, 0x29, 0x0a, 0x24, 0x70, 0x64, 0x66, 0x20, 0x3d, 0x20, 0x41, 0x77, 0x61, 0x69, 0x74,
		0x2d, 0x4f, 0x70, 0x20, 0x28, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x44, 0x61,
		0x74, 0x61, 0x2e, 0x50, 0x64, 0x66, 0x2e, 0x50, 0x64, 0x66, 0x44, 0x6f, 0x63, 0x75, 0x6d, 0x65,
		0x6e, 0x74, 0x5d, 0x3a, 0x3a, 0x4c, 0x6f, 0x61, 0x64, 0x46, 0x72, 0x6f, 0x6d, 0x46, 0x69, 0x6c,
		0x65, 0x41, 0x73, 0x79, 0x6e, 0x63, 0x28, 0x24, 0x66, 0x69, 0x6c, 0x65, 0x29, 0x29, 0x20, 0x28,
		0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x44, 0x61, 0x74, 0x61, 0x2e, 0x50, 0x64,
		0x66, 0x2e, 0x50, 0x64, 0x66, 0x44, 0x6f, 0x63, 0x75, 0x6d, 0x65, 0x6e, 0x74, 0x5d, 0x29, 0x0a,
		0x24, 0x66, 0x6f, 0x6c, 0x64, 0x65, 0x72, 0x20, 0x3d, 0x20, 0x41, 0x77, 0x61, 0x69, 0x74, 0x2d,
		0x4f, 0x70, 0x20, 0x28, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74, 0x6f,
		0x72, 0x61, 0x67, 0x65, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x46, 0x6f, 0x6c, 0x64,
		0x65, 0x72, 0x5d, 0x3a, 0x3a, 0x47, 0x65, 0x74, 0x46, 0x6f, 0x6c, 0x64, 0x65, 0x72, 0x46, 0x72,
		0x6f, 0x6d, 0x50, 0x61, 0x74, 0x68, 0x41, 0x73, 0x79, 0x6e, 0x63, 0x28, 0x24, 0x4f, 0x75, 0x74,
		0x44, 0x69, 0x72, 0x29, 0x29, 0x20, 0x28, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e,
		0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x46,
		0x6f, 0x6c, 0x64, 0x65, 0x72, 0x5d, 0x29, 0x0a, 0x0a, 0x66, 0x6f, 0x72, 0x20, 0x28, 0x24, 0x69,
		0x20, 0x3d, 0x20, 0x30, 0x3b, 0x20, 0x24, 0x69, 0x20, 0x2d, 0x6c, 0x74, 0x20, 0x24, 0x70, 0x64,
		0x66, 0x2e, 0x50, 0x61, 0x67, 0x65, 0x43, 0x6f, 0x75, 0x6e, 0x74, 0x3b, 0x20, 0x24, 0x69, 0x2b,
		0x2b, 0x29, 0x20, 0x7b, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x70, 0x61, 0x67, 0x65, 0x20, 0x3d,
		0x20, 0x24, 0x70, 0x64, 0x66, 0x2e, 0x47, 0x65, 0x74, 0x50, 0x61, 0x67, 0x65, 0x28, 0x24, 0x69,
		0x29, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x6e, 0x61, 0x6d, 0x65, 0x20, 0x3d, 0x20, 0x28, 0x27,
		0x70, 0x61, 0x67, 0x65, 0x5f, 0x7b, 0x30, 0x3a, 0x44, 0x34, 0x7d, 0x2e, 0x70, 0x6e, 0x67, 0x27,
		0x20, 0x2d, 0x66, 0x20, 0x24, 0x69, 0x29, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x6f, 0x75, 0x74,
		0x46, 0x69, 0x6c, 0x65, 0x20, 0x3d, 0x20, 0x41, 0x77, 0x61, 0x69, 0x74, 0x2d, 0x4f, 0x70, 0x20,
		0x28, 0x24, 0x66, 0x6f, 0x6c, 0x64, 0x65, 0x72, 0x2e, 0x43, 0x72, 0x65, 0x61, 0x74, 0x65, 0x46,
		0x69, 0x6c, 0x65, 0x41, 0x73, 0x79, 0x6e, 0x63, 0x28, 0x24, 0x6e, 0x61, 0x6d, 0x65, 0x2c, 0x20,
		0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65,
		0x2e, 0x43, 0x72, 0x65, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x43, 0x6f, 0x6c, 0x6c, 0x69, 0x73, 0x69,
		0x6f, 0x6e, 0x4f, 0x70, 0x74, 0x69, 0x6f, 0x6e, 0x5d, 0x3a, 0x3a, 0x52, 0x65, 0x70, 0x6c, 0x61,
		0x63, 0x65, 0x45, 0x78, 0x69, 0x73, 0x74, 0x69, 0x6e, 0x67, 0x29, 0x29, 0x20, 0x28, 0x5b, 0x57,
		0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x2e, 0x53,
		0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x46, 0x69, 0x6c, 0x65, 0x5d, 0x29, 0x0a, 0x20, 0x20, 0x20,
		0x20, 0x24, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x20, 0x3d, 0x20, 0x41, 0x77, 0x61, 0x69, 0x74,
		0x2d, 0x4f, 0x70, 0x20, 0x28, 0x24, 0x6f, 0x75, 0x74, 0x46, 0x69, 0x6c, 0x65, 0x2e, 0x4f, 0x70,
		0x65, 0x6e, 0x41, 0x73, 0x79, 0x6e, 0x63, 0x28, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73,
		0x2e, 0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x2e, 0x46, 0x69, 0x6c, 0x65, 0x41, 0x63, 0x63,
		0x65, 0x73, 0x73, 0x4d, 0x6f, 0x64, 0x65, 0x5d, 0x3a, 0x3a, 0x52, 0x65, 0x61, 0x64, 0x57, 0x72,
		0x69, 0x74, 0x65, 0x29, 0x29, 0x20, 0x28, 0x5b, 0x57, 0x69, 0x6e, 0x64, 0x6f, 0x77, 0x73, 0x2e,
		0x53, 0x74, 0x6f, 0x72, 0x61, 0x67, 0x65, 0x2e, 0x53, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x73, 0x2e,
		0x49, 0x52, 0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x41, 0x63, 0x63, 0x65, 0x73, 0x73, 0x53, 0x74, 0x72,
		0x65, 0x61, 0x6d, 0x5d, 0x29, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x6f, 0x70, 0x74, 0x73, 0x20,
		0x3d, 0x20, 0x4e, 0x65, 0x77, 0x2d, 0x4f, 0x62, 0x6a, 0x65, 0x63, 0x74, 0x20, 0x57, 0x69, 0x6e,
		0x64, 0x6f, 0x77, 0x73, 0x2e, 0x44, 0x61, 0x74, 0x61, 0x2e, 0x50, 0x64, 0x66, 0x2e, 0x50, 0x64,
		0x66, 0x50, 0x61, 0x67, 0x65, 0x52, 0x65, 0x6e, 0x64, 0x65, 0x72, 0x4f, 0x70, 0x74, 0x69, 0x6f,
		0x6e, 0x73, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x6f, 0x70, 0x74, 0x73, 0x2e, 0x44, 0x65, 0x73,
		0x74, 0x69, 0x6e, 0x61, 0x74, 0x69, 0x6f, 0x6e, 0x57, 0x69, 0x64, 0x74, 0x68, 0x20, 0x3d, 0x20,
		0x5b, 0x75, 0x69, 0x6e, 0x74, 0x33, 0x32, 0x5d, 0x28, 0x5b, 0x4d, 0x61, 0x74, 0x68, 0x5d, 0x3a,
		0x3a, 0x4d, 0x61, 0x78, 0x28, 0x32, 0x34, 0x38, 0x30, 0x2c, 0x20, 0x24, 0x70, 0x61, 0x67, 0x65,
		0x2e, 0x53, 0x69, 0x7a, 0x65, 0x2e, 0x57, 0x69, 0x64, 0x74, 0x68, 0x20, 0x2a, 0x20, 0x33, 0x29,
		0x29, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x41, 0x77, 0x61, 0x69, 0x74, 0x2d, 0x41, 0x63, 0x74, 0x69,
		0x6f, 0x6e, 0x20, 0x28, 0x24, 0x70, 0x61, 0x67, 0x65, 0x2e, 0x52, 0x65, 0x6e, 0x64, 0x65, 0x72,
		0x54, 0x6f, 0x53, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x41, 0x73, 0x79, 0x6e, 0x63, 0x28, 0x24, 0x73,
		0x74, 0x72, 0x65, 0x61, 0x6d, 0x2c, 0x20, 0x24, 0x6f, 0x70, 0x74, 0x73, 0x29, 0x29, 0x0a, 0x20,
		0x20, 0x20, 0x20, 0x24, 0x73, 0x74, 0x72, 0x65, 0x61, 0x6d, 0x2e, 0x44, 0x69, 0x73, 0x70, 0x6f,
		0x73, 0x65, 0x28, 0x29, 0x0a, 0x20, 0x20, 0x20, 0x20, 0x24, 0x70, 0x61, 0x67, 0x65, 0x2e, 0x44,
		0x69, 0x73, 0x70, 0x6f, 0x73, 0x65, 0x28, 0x29, 0x0a, 0x7d, 0x0a,
	}
	if err := os.WriteFile(psPath, psBytes, 0600); err != nil {
		return nil, err
	}

	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File", psPath, "-PdfPath", pdfPath, "-OutDir", tmpDir)
	hideConsoleWindow(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("PDF render failed: %v (%s)", err, string(out))
	}

	matches, _ := filepath.Glob(filepath.Join(tmpDir, "page_*.png"))
	sort.Strings(matches)
	var pages []image.Image
	for _, m := range matches {
		f, err := os.Open(m)
		if err != nil {
			continue
		}
		img, err := png.Decode(f)
		f.Close()
		if err == nil {
			pages = append(pages, img)
		}
	}
	if len(pages) == 0 {
		return nil, fmt.Errorf("no PNG pages rendered from PDF")
	}
	return pages, nil
}
func startIPPServer() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", handleIPPRequest)

	srv := &http.Server{
		Addr:         fmt.Sprintf(":%d", ippPort),
		Handler:      mux,
		ReadTimeout:  120 * time.Second,
		WriteTimeout: 120 * time.Second,
	}
	state.addLog(fmt.Sprintf("IPP AirPrint server listening on TCP port %d (50 MB max job limit active)", ippPort))
	if err := srv.ListenAndServe(); err != nil {
		state.addLog(fmt.Sprintf("ERROR: IPP server stopped: %v", err))
	}
}

func resolveTargetPrinter(urlPath string) PrinterConfig {
	state.mu.RLock()
	defer state.mu.RUnlock()

	slug := strings.TrimPrefix(urlPath, "/ipp/print/")
	slug = strings.TrimPrefix(slug, "/printers/")
	slug = strings.Trim(slug, "/")

	for _, p := range state.Config.Printers {
		if p.Enabled && (p.UUID == slug || sanitizeSlug(p.AirName) == slug) {
			return p
		}
	}
	for _, p := range state.Config.Printers {
		if p.Enabled {
			return p
		}
	}
	if len(state.Config.Printers) > 0 {
		return state.Config.Printers[0]
	}
	return PrinterConfig{WindowsName: "Default", AirName: "AirBridge Printer", Enabled: true}
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func handleIPPRequest(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		http.Redirect(w, r, fmt.Sprintf("http://localhost:%d", webPort), http.StatusFound)
		return
	}

	allowed, info := isClientIPAllowed(r.RemoteAddr)
	if !allowed {
		state.addLog("Security blocked print request: " + info)
		http.Error(w, "Blocked by AirBridge Security Policy", http.StatusForbidden)
		return
	}

	state.mu.RLock()
	limitMB := state.Config.Security.MaxJobMB
	state.mu.RUnlock()
	if limitMB <= 0 {
		limitMB = 50
	}
	limitBytes := int64(limitMB) * 1024 * 1024

	r.Body = http.MaxBytesReader(w, r.Body, limitBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			state.addLog(fmt.Sprintf("Security blocked oversized print job (>%d MB) from %s", limitMB, info))
			http.Error(w, fmt.Sprintf("Print job exceeds %d MB safety limit", limitMB), http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Bad IPP Request", http.StatusBadRequest)
		return
	}
	if len(body) < 8 {
		http.Error(w, "Bad IPP Request", http.StatusBadRequest)
		return
	}

	verMajor := body[0]
	verMinor := body[1]
	opID := binary.BigEndian.Uint16(body[2:4])
	reqID := binary.BigEndian.Uint32(body[4:8])

	docFormat, docData := parseIPPAttributesAndPayload(body[8:])
	printer := resolveTargetPrinter(r.URL.Path)

	hostIP := "127.0.0.1"
	state.mu.RLock()
	if len(state.ActiveIPs) > 0 {
		hostIP = state.ActiveIPs[0]
	}
	state.mu.RUnlock()
	printerURI := fmt.Sprintf("ipp://%s:%d/ipp/print/%s", hostIP, ippPort, printer.UUID)

	w.Header().Set("Content-Type", "application/ipp")

	switch opID {
	case 0x000B:
		resp := buildIPPPrinterAttributes(verMajor, verMinor, reqID, printerURI, printer.AirName)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)

	case 0x0004:
		resp := buildIPPSimpleStatus(verMajor, verMinor, reqID, 0x0000)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)

	case 0x0005:
		jobID := recordNewJob(printer.AirName, "pending", 0, "Queued", r.RemoteAddr)
		resp := buildIPPJobResponse(verMajor, verMinor, reqID, printerURI, jobID, 3)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)

	case 0x0002, 0x0006:
		jobID := recordNewJob(printer.AirName, docFormat, 1, "Printing", r.RemoteAddr)
		go processAndPrintDocument(jobID, printer, docFormat, docData)
		resp := buildIPPJobResponse(verMajor, verMinor, reqID, printerURI, jobID, 9)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)

	case 0x0009:
		resp := buildIPPJobResponse(verMajor, verMinor, reqID, printerURI, 1, 9)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)

	default:
		resp := buildIPPSimpleStatus(verMajor, verMinor, reqID, 0x0000)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	}
}

func recordNewJob(printerName, format string, pages int, status, remoteAddr string) int {
	state.mu.Lock()
	defer state.mu.Unlock()
	id := state.NextJobID
	state.NextJobID++
	ip := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		ip = h
	}
	state.Jobs = append([]JobRecord{{
		ID:       id,
		Time:     time.Now().Format("15:04:05"),
		Printer:  printerName,
		Format:   format,
		Pages:    pages,
		Status:   status,
		ClientIP: ip,
	}}, state.Jobs...)
	if len(state.Jobs) > 30 {
		state.Jobs = state.Jobs[:30]
	}
	return id
}

func updateJobStatus(jobID int, pages int, status string) {
	state.mu.Lock()
	defer state.mu.Unlock()
	for i := range state.Jobs {
		if state.Jobs[i].ID == jobID {
			if pages > 0 {
				state.Jobs[i].Pages = pages
			}
			state.Jobs[i].Status = status
			break
		}
	}
}

func processAndPrintDocument(jobID int, printer PrinterConfig, format string, payload []byte) {
	if len(payload) == 0 {
		updateJobStatus(jobID, 0, "Empty payload")
		return
	}
	state.addLog(fmt.Sprintf("Job #%d received (%s, %d KB) -> %s", jobID, format, len(payload)/1024, printer.WindowsName))

	var pages []image.Image
	var err error

	lowerFmt := strings.ToLower(format)
	switch {
	case strings.Contains(lowerFmt, "urf") || (len(payload) >= 8 && string(payload[:8]) == "UNIRAST\x00"):
		pages, err = decodeAppleURF(payload)
	case strings.Contains(lowerFmt, "pdf") || (len(payload) >= 4 && string(payload[:4]) == "%PDF"):
		pages, err = renderPDFViaWindowsWinRT(payload)
	default:
		img, _, decErr := image.Decode(bytes.NewReader(payload))
		if decErr != nil {
			err = decErr
		} else {
			pages = []image.Image{img}
		}
	}

	if err != nil {
		state.addLog(fmt.Sprintf("Job #%d decode error: %v", jobID, err))
		updateJobStatus(jobID, 0, "Error: "+err.Error())
		return
	}

	if err := printImagesToWindowsPrinter(printer.WindowsName, fmt.Sprintf("iPhone AirPrint #%d", jobID), pages); err != nil {
		state.addLog(fmt.Sprintf("Job #%d spooler error: %v", jobID, err))
		updateJobStatus(jobID, len(pages), "Spooler Error")
		return
	}

	state.addLog(fmt.Sprintf("Job #%d printed (%d page(s)) on %s", jobID, len(pages), printer.WindowsName))
	updateJobStatus(jobID, len(pages), "Printed")
}

func parseIPPAttributesAndPayload(b []byte) (string, []byte) {
	docFormat := "application/octet-stream"
	i := 0
	for i < len(b) {
		tag := b[i]
		i++
		if tag == 0x03 {
			return docFormat, b[i:]
		}
		if tag <= 0x0F {
			continue
		}
		if i+2 > len(b) {
			break
		}
		nameLen := int(binary.BigEndian.Uint16(b[i : i+2]))
		i += 2
		if i+nameLen+2 > len(b) {
			break
		}
		name := string(b[i : i+nameLen])
		i += nameLen
		valLen := int(binary.BigEndian.Uint16(b[i : i+2]))
		i += 2
		if i+valLen > len(b) {
			break
		}
		val := string(b[i : i+valLen])
		i += valLen
		if name == "document-format" && val != "" {
			docFormat = val
		}
	}
	return docFormat, nil
}

func writeIPPAttr(buf *bytes.Buffer, tag byte, name string, val []byte) {
	buf.WriteByte(tag)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(name)))
	buf.WriteString(name)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(val)))
	buf.Write(val)
}

func writeIPPString(buf *bytes.Buffer, tag byte, name, val string) {
	writeIPPAttr(buf, tag, name, []byte(val))
}

func writeIPPInt(buf *bytes.Buffer, tag byte, name string, val int32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(val))
	writeIPPAttr(buf, tag, name, b[:])
}

func writeIPPBool(buf *bytes.Buffer, name string, val bool) {
	v := byte(0)
	if val {
		v = 1
	}
	writeIPPAttr(buf, 0x22, name, []byte{v})
}

func buildIPPSimpleStatus(maj, min byte, reqID uint32, status uint16) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{maj, min})
	_ = binary.Write(&buf, binary.BigEndian, status)
	_ = binary.Write(&buf, binary.BigEndian, reqID)
	buf.WriteByte(0x01)
	writeIPPString(&buf, 0x47, "attributes-charset", "utf-8")
	writeIPPString(&buf, 0x48, "attributes-natural-language", "en")
	buf.WriteByte(0x03)
	return buf.Bytes()
}

func buildIPPJobResponse(maj, min byte, reqID uint32, printerURI string, jobID int, jobState int32) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{maj, min})
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&buf, binary.BigEndian, reqID)
	buf.WriteByte(0x01)
	writeIPPString(&buf, 0x47, "attributes-charset", "utf-8")
	writeIPPString(&buf, 0x48, "attributes-natural-language", "en")
	buf.WriteByte(0x02)
	writeIPPString(&buf, 0x45, "job-uri", fmt.Sprintf("%s/%d", printerURI, jobID))
	writeIPPInt(&buf, 0x21, "job-id", int32(jobID))
	writeIPPInt(&buf, 0x23, "job-state", jobState)
	writeIPPString(&buf, 0x44, "job-state-reasons", "none")
	buf.WriteByte(0x03)
	return buf.Bytes()
}

func buildIPPPrinterAttributes(maj, min byte, reqID uint32, printerURI, printerName string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{maj, min})
	_ = binary.Write(&buf, binary.BigEndian, uint16(0x0000))
	_ = binary.Write(&buf, binary.BigEndian, reqID)

	buf.WriteByte(0x01)
	writeIPPString(&buf, 0x47, "attributes-charset", "utf-8")
	writeIPPString(&buf, 0x48, "attributes-natural-language", "en")

	buf.WriteByte(0x04)
	writeIPPString(&buf, 0x45, "printer-uri-supported", printerURI)
	writeIPPString(&buf, 0x45, "printer-uri", printerURI)
	writeIPPString(&buf, 0x44, "uri-security-supported", "none")
	writeIPPString(&buf, 0x44, "uri-authentication-supported", "none")
	writeIPPString(&buf, 0x42, "printer-name", printerName)
	writeIPPString(&buf, 0x41, "printer-info", printerName)
	writeIPPString(&buf, 0x41, "printer-location", "Local PC")
	writeIPPString(&buf, 0x41, "printer-make-and-model", "AirBridge Universal Printer")
	writeIPPString(&buf, 0x41, "printer-device-id", "MFG:AirBridge;MDL:Universal Printer;CLS:PRINTER;CMD:PDF,URF,JPEG,PNG;")
	writeIPPInt(&buf, 0x23, "printer-state", 3)
	writeIPPString(&buf, 0x44, "printer-state-reasons", "none")
	writeIPPString(&buf, 0x44, "ipp-versions-supported", "1.1")
	writeIPPString(&buf, 0x44, "", "2.0")
	writeIPPString(&buf, 0x44, "ipp-features-supported", "airprint")

	ops := []int32{0x0002, 0x0004, 0x0005, 0x0006, 0x0008, 0x0009, 0x000A, 0x000B}
	for i, op := range ops {
		n := ""
		if i == 0 {
			n = "operations-supported"
		}
		writeIPPInt(&buf, 0x23, n, op)
	}

	writeIPPString(&buf, 0x47, "charset-configured", "utf-8")
	writeIPPString(&buf, 0x47, "charset-supported", "utf-8")
	writeIPPString(&buf, 0x48, "natural-language-configured", "en")
	writeIPPString(&buf, 0x48, "generated-natural-language-supported", "en")

	formats := []string{"application/pdf", "image/urf", "image/jpeg", "image/png", "application/octet-stream"}
	for i, f := range formats {
		n := ""
		if i == 0 {
			n = "document-format-supported"
		}
		writeIPPString(&buf, 0x49, n, f)
	}
	writeIPPString(&buf, 0x49, "document-format-default", "application/pdf")
	writeIPPBool(&buf, "printer-is-accepting-jobs", true)
	writeIPPInt(&buf, 0x21, "queued-job-count", 0)
	writeIPPString(&buf, 0x44, "pdl-override-supported", "attempted")
	writeIPPInt(&buf, 0x21, "printer-up-time", int32(time.Now().Unix()%1000000))
	writeIPPString(&buf, 0x44, "compression-supported", "none")
	writeIPPBool(&buf, "color-supported", true)
	writeIPPString(&buf, 0x44, "print-color-mode-supported", "auto")
	writeIPPString(&buf, 0x44, "", "color")
	writeIPPString(&buf, 0x44, "", "monochrome")
	writeIPPString(&buf, 0x44, "print-color-mode-default", "auto")
	writeIPPString(&buf, 0x44, "sides-supported", "one-sided")
	writeIPPString(&buf, 0x44, "", "two-sided-long-edge")
	writeIPPString(&buf, 0x44, "", "two-sided-short-edge")
	writeIPPString(&buf, 0x44, "sides-default", "one-sided")
	writeIPPString(&buf, 0x44, "media-supported", "iso_a4_210x297mm")
	writeIPPString(&buf, 0x44, "", "na_letter_8.5x11in")
	writeIPPString(&buf, 0x44, "", "iso_a5_148x210mm")
	writeIPPString(&buf, 0x44, "media-default", "iso_a4_210x297mm")
	writeIPPString(&buf, 0x44, "output-bin-supported", "face-down")
	writeIPPString(&buf, 0x44, "output-bin-default", "face-down")

	urf := []string{"W8", "SRGB24", "CP1", "RS600", "DM1"}
	for i, u := range urf {
		n := ""
		if i == 0 {
			n = "urf-supported"
		}
		writeIPPString(&buf, 0x44, n, u)
	}

	buf.WriteByte(0x03)
	return buf.Bytes()
}

type netIfaceInfo struct {
	Iface net.Interface
	IP    net.IP
}

func getActiveIPv4Interfaces() []netIfaceInfo {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var list []netIfaceInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		lower := strings.ToLower(iface.Name)
		if strings.Contains(lower, "vethernet") || strings.Contains(lower, "vmware") || strings.Contains(lower, "virtualbox") || strings.Contains(lower, "wsl") {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok {
				if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLinkLocalUnicast() {
					list = append(list, netIfaceInfo{Iface: iface, IP: ip4})
				}
			}
		}
	}
	return list
}

func startMDNSBroadcaster() {
	hostName, err := os.Hostname()
	if err != nil || hostName == "" {
		hostName = "WindowsPC"
	}
	hostName = sanitizeSlug(hostName)
	state.mu.Lock()
	state.HostName = hostName
	state.mu.Unlock()

	udpAddr, err := net.ResolveUDPAddr("udp4", mdnsAddr)
	if err != nil {
		state.addLog(fmt.Sprintf("mDNS resolve error: %v", err))
		return
	}

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 5353})
	if err != nil {
		state.addLog(fmt.Sprintf("Warning: Port 5353 busy (%v), opening fallback mDNS socket", err))
		conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			state.addLog(fmt.Sprintf("ERROR: Cannot open UDP socket for mDNS: %v", err))
			return
		}
	}
	defer conn.Close()

	pconn := ipv4.NewPacketConn(conn)
	_ = pconn.SetMulticastTTL(255)
	_ = pconn.SetMulticastLoopback(true)

	groupIP := net.ParseIP("224.0.0.251")
	joined := make(map[int]bool)

	go func() {
		buf := make([]byte, 4096)
		for {
			n, _, src, err := pconn.ReadFrom(buf)
			if err != nil {
				time.Sleep(500 * time.Millisecond)
				continue
			}
			if n < 12 {
				continue
			}
			flags := binary.BigEndian.Uint16(buf[2:4])
			if flags&0x8000 != 0 {
				continue
			}
			state.mu.RLock()
			canBroadcast := state.Broadcasting
			state.mu.RUnlock()
			if !canBroadcast {
				continue
			}

			pktStr := strings.ToLower(string(buf[:n]))
			if strings.Contains(pktStr, "ipp") || strings.Contains(pktStr, "printer") || strings.Contains(pktStr, "universal") || strings.Contains(pktStr, hostName) {
				active := getActiveIPv4Interfaces()
				for _, ni := range active {
					pkt := buildAirPrintMDNSPacket(hostName, ni.IP, 120)
					_ = pconn.SetMulticastInterface(&ni.Iface)
					_, _ = pconn.WriteTo(pkt, nil, udpAddr)
					if src != nil {
						_, _ = pconn.WriteTo(pkt, nil, src)
					}
				}
			}
		}
	}()

	var prevStatusSig string
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	sendGoodbye := func() {
		active := getActiveIPv4Interfaces()
		for _, ni := range active {
			pkt := buildAirPrintMDNSPacket(hostName, ni.IP, 0)
			_ = pconn.SetMulticastInterface(&ni.Iface)
			_, _ = pconn.WriteTo(pkt, nil, udpAddr)
		}
	}

	announceAll := func(forceLog bool) {
		active := getActiveIPv4Interfaces()
		var ips []string
		for _, ni := range active {
			ips = append(ips, ni.IP.String())
		}
		sort.Strings(ips)
		ipKey := strings.Join(ips, ",")

		currentSSID := ""
		if len(ips) > 0 {
			currentSSID = getCurrentWindowsSSID()
		}

		allowed, blockReason := evaluateBroadcastAllowed(ips, currentSSID)
		statusSig := fmt.Sprintf("%v|%s|%s|%s", allowed, ipKey, currentSSID, blockReason)

		state.mu.Lock()
		wasBroadcasting := state.Broadcasting
		state.ActiveIPs = ips
		state.CurrentSSID = currentSSID
		state.Broadcasting = allowed
		state.BlockReason = blockReason
		state.LastRefresh = time.Now().Format("15:04:05")
		state.mu.Unlock()

		if wasBroadcasting && !allowed {
			sendGoodbye()
		}

		if statusSig != prevStatusSig || forceLog {
			joined = make(map[int]bool)
			for _, ni := range active {
				if err := pconn.JoinGroup(&ni.Iface, &net.UDPAddr{IP: groupIP}); err == nil {
					joined[ni.Iface.Index] = true
				}
			}
			if allowed {
				state.addLog(fmt.Sprintf("AirPrint ACTIVE on Wi-Fi \"%s\" (IP: %s)", currentSSID, ipKey))
			} else {
				state.addLog("AirPrint SILENT: " + blockReason)
			}
			prevStatusSig = statusSig
		} else {
			for _, ni := range active {
				if !joined[ni.Iface.Index] {
					if err := pconn.JoinGroup(&ni.Iface, &net.UDPAddr{IP: groupIP}); err == nil {
						joined[ni.Iface.Index] = true
					}
				}
			}
		}

		if !allowed {
			return
		}

		for _, ni := range active {
			pkt := buildAirPrintMDNSPacket(hostName, ni.IP, 120)
			_ = pconn.SetMulticastInterface(&ni.Iface)
			_, _ = pconn.WriteTo(pkt, nil, udpAddr)
		}
	}

	announceAll(true)
	for {
		select {
		case <-ticker.C:
			announceAll(false)
		case <-state.forceAnnCh:
			announceAll(true)
		case <-state.goodbyeCh:
			sendGoodbye()
			announceAll(true)
		}
	}
}

func encodeDNSName(buf *bytes.Buffer, name string) {
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) > 63 {
			label = label[:63]
		}
		buf.WriteByte(byte(len(label)))
		buf.WriteString(label)
	}
	buf.WriteByte(0x00)
}

func writeDNSRecord(buf *bytes.Buffer, name string, rtype, rclass uint16, ttl uint32, rdata []byte) {
	encodeDNSName(buf, name)
	_ = binary.Write(buf, binary.BigEndian, rtype)
	_ = binary.Write(buf, binary.BigEndian, rclass)
	_ = binary.Write(buf, binary.BigEndian, ttl)
	_ = binary.Write(buf, binary.BigEndian, uint16(len(rdata)))
	buf.Write(rdata)
}

func buildAirPrintMDNSPacket(hostName string, ip net.IP, ttl uint32) []byte {
	state.mu.RLock()
	printers := append([]PrinterConfig(nil), state.Config.Printers...)
	state.mu.RUnlock()

	var enabled []PrinterConfig
	for _, p := range printers {
		if p.Enabled {
			enabled = append(enabled, p)
		}
	}

	hostFQDN := hostName + ".local"
	var answers bytes.Buffer
	ansCount := uint16(0)

	if ip4 := ip.To4(); ip4 != nil {
		writeDNSRecord(&answers, hostFQDN, 1, 0x8001, ttl, ip4)
		ansCount++
	}

	for _, p := range enabled {
		instName := p.AirName
		if len(instName) > 60 {
			instName = instName[:60]
		}
		serviceInstance := instName + "._ipp._tcp.local"
		printerInstance := instName + "._printer._tcp.local"

		var ptrIPP bytes.Buffer
		encodeDNSName(&ptrIPP, serviceInstance)
		writeDNSRecord(&answers, "_ipp._tcp.local", 12, 0x0001, ttl, ptrIPP.Bytes())
		writeDNSRecord(&answers, "_universal._sub._ipp._tcp.local", 12, 0x0001, ttl, ptrIPP.Bytes())
		ansCount += 2

		var ptrPrt bytes.Buffer
		encodeDNSName(&ptrPrt, printerInstance)
		writeDNSRecord(&answers, "_printer._tcp.local", 12, 0x0001, ttl, ptrPrt.Bytes())
		ansCount++

		var srv bytes.Buffer
		_ = binary.Write(&srv, binary.BigEndian, uint16(0))
		_ = binary.Write(&srv, binary.BigEndian, uint16(0))
		_ = binary.Write(&srv, binary.BigEndian, uint16(ippPort))
		encodeDNSName(&srv, hostFQDN)
		writeDNSRecord(&answers, serviceInstance, 33, 0x8001, ttl, srv.Bytes())
		ansCount++

		txts := []string{
			"txtvers=1",
			"qtotal=1",
			"rp=ipp/print/" + p.UUID,
			"ty=" + p.AirName,
			fmt.Sprintf("adminurl=http://%s:%d/", hostFQDN, webPort),
			"note=AirBridge Windows",
			"priority=0",
			"product=(AirBridge Universal Printer)",
			"pdl=application/pdf,image/urf,image/jpeg,image/png,application/octet-stream",
			"URF=W8,SRGB24,CP1,RS600,DM1",
			"UUID=" + p.UUID,
			"Color=T",
			"Duplex=T",
			"Copies=T",
			"usb_MFG=AirBridge",
			"usb_MDL=Universal Printer",
		}
		var txtBuf bytes.Buffer
		for _, kv := range txts {
			if len(kv) > 255 {
				kv = kv[:255]
			}
			txtBuf.WriteByte(byte(len(kv)))
			txtBuf.WriteString(kv)
		}
		writeDNSRecord(&answers, serviceInstance, 16, 0x8001, ttl, txtBuf.Bytes())
		ansCount++
	}

	var pkt bytes.Buffer
	_ = binary.Write(&pkt, binary.BigEndian, uint16(0))
	_ = binary.Write(&pkt, binary.BigEndian, uint16(0x8400))
	_ = binary.Write(&pkt, binary.BigEndian, uint16(0))
	_ = binary.Write(&pkt, binary.BigEndian, ansCount)
	_ = binary.Write(&pkt, binary.BigEndian, uint16(0))
	_ = binary.Write(&pkt, binary.BigEndian, uint16(0))
	pkt.Write(answers.Bytes())
	return pkt.Bytes()
}

func startWebDashboard() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
	})

	mux.HandleFunc("/api/ping", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("AirBridge OK"))
	})

	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		state.mu.RLock()
		defer state.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version":      appVersion,
			"host":         state.HostName,
			"active_ips":   state.ActiveIPs,
			"current_ssid": state.CurrentSSID,
			"broadcasting": state.Broadcasting,
			"block_reason": state.BlockReason,
			"last_refresh": state.LastRefresh,
			"printers":     state.Config.Printers,
			"security":     state.Config.Security,
			"jobs":         state.Jobs,
			"logs":         state.Logs,
		})
	})

	mux.HandleFunc("/api/save", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var payload struct {
			Printers []PrinterConfig `json:"printers"`
			Security SecurityConfig  `json:"security"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		state.mu.Lock()
		for i := range payload.Printers {
			if payload.Printers[i].UUID == "" {
				payload.Printers[i].UUID = deterministicUUID(payload.Printers[i].WindowsName)
			}
			if strings.TrimSpace(payload.Printers[i].AirName) == "" {
				payload.Printers[i].AirName = payload.Printers[i].WindowsName
			}
		}
		if payload.Security.MaxJobMB <= 0 {
			payload.Security.MaxJobMB = 50
		}
		state.Config.Printers = payload.Printers
		state.Config.Security = payload.Security
		saveConfigLocked()
		state.mu.Unlock()

		state.addLog("Updated printer & security settings")
		select {
		case state.forceAnnCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/toggle-pause", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		state.mu.Lock()
		state.Config.Security.Paused = !state.Config.Security.Paused
		paused := state.Config.Security.Paused
		saveConfigLocked()
		state.mu.Unlock()

		if paused {
			state.addLog("User paused AirPrint sharing")
			select {
			case state.goodbyeCh <- struct{}{}:
			default:
			}
		} else {
			state.addLog("User resumed AirPrint sharing")
			select {
			case state.forceAnnCh <- struct{}{}:
			default:
			}
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/trust-current-wifi", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		ssid := getCurrentWindowsSSID()
		if ssid == "" {
			http.Error(w, "No Wi-Fi connected", http.StatusBadRequest)
			return
		}
		state.mu.Lock()
		exists := false
		for _, s := range state.Config.Security.AllowedSSIDs {
			if strings.EqualFold(s, ssid) {
				exists = true
				break
			}
		}
		if !exists {
			state.Config.Security.AllowedSSIDs = append(state.Config.Security.AllowedSSIDs, ssid)
		}
		saveConfigLocked()
		state.mu.Unlock()

		state.addLog(fmt.Sprintf("Added \"%s\" to Approved Wi-Fi list", ssid))
		select {
		case state.forceAnnCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/api/refresh", func(w http.ResponseWriter, r *http.Request) {
		syncPrintersWithWindows()
		state.addLog("Manual Wi-Fi & printer refresh triggered")
		select {
		case state.forceAnnCh <- struct{}{}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{
		Addr:    fmt.Sprintf("127.0.0.1:%d", webPort),
		Handler: mux,
	}
	_ = srv.ListenAndServe()
}

func openBrowser(url string) {
	if runtime.GOOS == "windows" {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
}

func isAlreadyRunning() bool {
	client := &http.Client{Timeout: 350 * time.Millisecond}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/api/ping", webPort))
	if err == nil {
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	return false
}

func main() {
	silent := false
	for _, arg := range os.Args[1:] {
		if arg == "--silent" || arg == "-silent" {
			silent = true
		}
	}

	if isAlreadyRunning() {
		if !silent {
			openBrowser(fmt.Sprintf("http://localhost:%d", webPort))
		}
		return
	}

	loadConfig()
	go startIPPServer()
	go startMDNSBroadcaster()
	go startWebDashboard()

	if !silent {
		time.Sleep(400 * time.Millisecond)
		openBrowser(fmt.Sprintf("http://localhost:%d", webPort))
	}

	select {}
}

