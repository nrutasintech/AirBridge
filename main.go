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
	appVersion    = "1.2.1"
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

// ============================================================================
// WI-FI SSID & SECURITY POLICY EVALUATION
// ============================================================================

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

// ============================================================================
// WINDOWS SPOOLER & GDI PRINTING (winspool.drv + gdi32.dll)
// ============================================================================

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

// ============================================================================
// DOCUMENT DECODERS (Apple URF Raster, PDF via Windows.Data.Pdf, JPEG/PNG)
// ============================================================================

func decodeAppleURF(data []byte) ([]image.Image, error) {
	if len(data) < 12 || string(data[:8]) != "UNIRAST\x00" {
		return nil, fmt.Errorf("invalid URF header")
	}
	pageCount := int(binary.BigEndian.Uint32(data[8:12]))
