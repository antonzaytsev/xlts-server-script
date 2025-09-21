package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

type PromptConfig struct {
	Port              int
	ServerNames       []string
	Destination       string
	ClientUUID        string
	Flow              string
	ShortID           string
	EnableFirewall    bool
	EnableBBR         bool
	ServiceName       string
	AdvertisedAddress string
	Fingerprint       string
}

type RealityKeys struct {
	PrivateKey string
	PublicKey  string
}

func main() {
	ctx := context.Background()

	ensureRoot()

	pc := askPrompts()

	fmt.Println("\nDetecting OS and preparing dependencies...")
	distro := detectDistro()
	if err := installDeps(ctx, distro); err != nil {
		fatal("failed to install dependencies: %v", err)
	}

	fmt.Println("Downloading and installing Xray...")
	assetURL, err := getXrayAssetURL()
	if err != nil {
		fatal("failed to determine Xray asset URL: %v", err)
	}

	zipPath, err := downloadFile(assetURL)
	if err != nil {
		fatal("failed to download Xray: %v", err)
	}
	defer os.Remove(zipPath)

	if err := installXrayFromZip(zipPath); err != nil {
		fatal("failed to install Xray: %v", err)
	}

	fmt.Println("Generating REALITY keys and Xray config...")
	realityKeys, err := generateRealityKeys()
	if err != nil {
		fatal("failed to generate keys: %v", err)
	}

	if pc.ClientUUID == "" {
		pc.ClientUUID = mustGenUUID()
	}
	if pc.ShortID == "" {
		pc.ShortID = randomShortID()
	}

	if pc.Destination == "" {
		pc.Destination = fmt.Sprintf("%s:443", pc.ServerNames[0])
	}

	if err := writeXrayConfig(pc, realityKeys); err != nil {
		fatal("failed to write Xray config: %v", err)
	}

	if err := installSystemd(pc); err != nil {
		fatal("failed to install systemd service: %v", err)
	}

	if pc.EnableFirewall {
		if err := openFirewallPorts(pc.Port); err != nil {
			fmt.Printf("Warning: could not configure firewall automatically: %v\n", err)
		}
	}

	if pc.EnableBBR {
		if err := enableBBR(ctx); err != nil {
			fmt.Printf("Warning: could not enable BBR automatically: %v\n", err)
		}
	}

	if pc.AdvertisedAddress == "" {
		pc.AdvertisedAddress = discoverPublicAddress()
	}

	fmt.Println()
	printStatusAndClientInfo(ctx, pc, realityKeys)
}

func ensureRoot() {
	if os.Geteuid() != 0 {
		fatal("this program must be run as root")
	}
}

func askPrompts() PromptConfig {
	reader := bufio.NewReader(os.Stdin)

	defaultPort := 443
	port := askInt(reader, "Port to listen on", defaultPort)

	defaultServer := "www.cloudflare.com"
	serverName := askString(reader, "TLS Server Name (REALITY decoy)", defaultServer)

	flow := askString(reader, "VLESS flow", "xtls-rprx-vision")

	fp := askString(reader, "Client fingerprint (fp)", "chrome")

	enableFirewall := askBool(reader, "Open firewall for the chosen port", true)
	enableBBR := askBool(reader, "Enable TCP BBR congestion control (recommended)", true)

	service := askString(reader, "Systemd service name", "xray")

	advAddr := askString(reader, "Domain/IP clients will connect to (leave blank to auto-detect)", "")

	return PromptConfig{
		Port:              port,
		ServerNames:       []string{serverName},
		Destination:       "",
		ClientUUID:        "",
		Flow:              flow,
		ShortID:           "",
		EnableFirewall:    enableFirewall,
		EnableBBR:         enableBBR,
		ServiceName:       service,
		AdvertisedAddress: advAddr,
		Fingerprint:       fp,
	}
}

func askString(r *bufio.Reader, prompt string, def string) string {
	fmt.Printf("%s [%s]: ", prompt, def)
	text, _ := r.ReadString('\n')
	text = strings.TrimSpace(text)
	if text == "" {
		return def
	}
	return text
}

func askInt(r *bufio.Reader, prompt string, def int) int {
	for {
		fmt.Printf("%s [%d]: ", prompt, def)
		text, _ := r.ReadString('\n')
		text = strings.TrimSpace(text)
		if text == "" {
			return def
		}
		var v int
		_, err := fmt.Sscanf(text, "%d", &v)
		if err == nil && v > 0 && v < 65536 {
			return v
		}
		fmt.Println("Please enter a valid port number (1-65535).")
	}
}

func askBool(r *bufio.Reader, prompt string, def bool) bool {
	defStr := "y"
	if !def {
		defStr = "n"
	}
	for {
		fmt.Printf("%s [y/n, default %s]: ", prompt, defStr)
		text, _ := r.ReadString('\n')
		text = strings.TrimSpace(strings.ToLower(text))
		if text == "" {
			return def
		}
		if text == "y" || text == "yes" {
			return true
		}
		if text == "n" || text == "no" {
			return false
		}
		fmt.Println("Please enter 'y' or 'n'.")
	}
}

type Distro string

const (
	DistroDebian Distro = "debian"
	DistroUbuntu Distro = "ubuntu"
	DistroCentOS Distro = "centos"
	DistroRHEL   Distro = "rhel"
	DistroFedora Distro = "fedora"
	DistroArch   Distro = "arch"
	DistroAlpine Distro = "alpine"
	DistroOther  Distro = "other"
)

func detectDistro() Distro {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return DistroOther
	}
	content := strings.ToLower(string(b))
	if strings.Contains(content, "ubuntu") {
		return DistroUbuntu
	}
	if strings.Contains(content, "debian") {
		return DistroDebian
	}
	if strings.Contains(content, "centos") {
		return DistroCentOS
	}
	if strings.Contains(content, "rhel") {
		return DistroRHEL
	}
	if strings.Contains(content, "fedora") {
		return DistroFedora
	}
	if strings.Contains(content, "arch") {
		return DistroArch
	}
	if strings.Contains(content, "alpine") {
		return DistroAlpine
	}
	return DistroOther
}

func installDeps(ctx context.Context, d Distro) error {
	cmds := [][]string{}
	switch d {
	case DistroUbuntu, DistroDebian:
		cmds = append(cmds,
			[]string{"bash", "-lc", "apt-get update -y"},
			[]string{"bash", "-lc", "DEBIAN_FRONTEND=noninteractive apt-get install -y curl unzip iproute2"},
		)
	case DistroCentOS, DistroRHEL:
		cmds = append(cmds,
			[]string{"bash", "-lc", "yum install -y curl unzip iproute"},
		)
	case DistroFedora:
		cmds = append(cmds,
			[]string{"bash", "-lc", "dnf install -y curl unzip iproute"},
		)
	case DistroArch:
		cmds = append(cmds,
			[]string{"bash", "-lc", "pacman -Sy --noconfirm curl unzip iproute2"},
		)
	case DistroAlpine:
		cmds = append(cmds,
			[]string{"bash", "-lc", "apk add --no-cache curl unzip iproute2"},
		)
	default:
		// Best effort: try apt, then yum
		cmds = append(cmds,
			[]string{"bash", "-lc", "command -v apt-get >/dev/null 2>&1 && apt-get update -y || true"},
			[]string{"bash", "-lc", "command -v apt-get >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y curl unzip iproute2 || true"},
			[]string{"bash", "-lc", "command -v yum >/dev/null 2>&1 && yum install -y curl unzip iproute || true"},
		)
	}
	for _, c := range cmds {
		if len(c) == 0 {
			continue
		}
		if err := runLogged(ctx, c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func getXrayAssetURL() (string, error) {
	arch := runtime.GOARCH
	var asset string
	switch arch {
	case "amd64":
		asset = "Xray-linux-64.zip"
	case "arm64":
		asset = "Xray-linux-arm64-v8a.zip"
	case "386":
		asset = "Xray-linux-32.zip"
	default:
		return "", fmt.Errorf("unsupported architecture: %s", arch)
	}
	return fmt.Sprintf("https://github.com/XTLS/Xray-core/releases/latest/download/%s", asset), nil
}

func downloadFile(url string) (string, error) {
	resp, err := http.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("download failed: %s", resp.Status)
	}

	tmpFile, err := os.CreateTemp("", "xray-*.zip")
	if err != nil {
		return "", err
	}
	defer tmpFile.Close()
	if _, err := io.Copy(tmpFile, resp.Body); err != nil {
		return "", err
	}
	return tmpFile.Name(), nil
}

func installXrayFromZip(zipPath string) error {
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer r.Close()

	binaryDir := "/usr/local/bin"
	shareDir := "/usr/local/share/xray"
	if err := os.MkdirAll(binaryDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(shareDir, 0o755); err != nil {
		return err
	}

	for _, f := range r.File {
		name := f.Name
		if strings.HasSuffix(name, "/") {
			continue
		}
		var target string
		lower := strings.ToLower(name)
		if lower == "xray" || strings.HasSuffix(lower, "/xray") {
			target = filepath.Join(binaryDir, "xray")
		} else if strings.HasSuffix(lower, "geoip.dat") || strings.HasSuffix(lower, "geosite.dat") {
			target = filepath.Join(shareDir, filepath.Base(name))
		} else {
			// skip other files
			continue
		}
		if err := extractFile(f, target); err != nil {
			return err
		}
		if strings.HasSuffix(target, "/xray") {
			if err := os.Chmod(target, 0o755); err != nil {
				return err
			}
		}
	}
	return nil
}

func extractFile(f *zip.File, target string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	tmp := target + ".tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		out.Close()
		return err
	}
	out.Close()
	return os.Rename(tmp, target)
}

func generateRealityKeys() (RealityKeys, error) {
	var priv [32]byte
	if _, err := io.ReadFull(rand.Reader, priv[:]); err != nil {
		return RealityKeys{}, err
	}
	// Clamp private key per X25519
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	var pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)

	privB64 := base64.RawURLEncoding.EncodeToString(priv[:])
	pubB64 := base64.RawURLEncoding.EncodeToString(pub[:])
	return RealityKeys{PrivateKey: privB64, PublicKey: pubB64}, nil
}

func randomShortID() string {
	// 8 to 16 hex chars
	length := 16
	b := make([]byte, length/2)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "1122334455667788"
	}
	return strings.ToLower(hex.EncodeToString(b))
}

func mustGenUUID() string {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		fatal("failed to read random: %v", err)
	}
	// UUID v4
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

type xrayConfig struct {
	Log struct {
		Loglevel string `json:"loglevel"`
	} `json:"log"`
	Inbounds  []any `json:"inbounds"`
	Outbounds []any `json:"outbounds"`
}

func writeXrayConfig(pc PromptConfig, keys RealityKeys) error {
	confDir := "/etc/xray"
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		return err
	}
	configPath := filepath.Join(confDir, "config.json")

	client := map[string]any{
		"id":   pc.ClientUUID,
		"flow": pc.Flow,
	}
	inbound := map[string]any{
		"listen":   "0.0.0.0",
		"port":     pc.Port,
		"protocol": "vless",
		"settings": map[string]any{
			"clients":    []any{client},
			"decryption": "none",
		},
		"streamSettings": map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"show":        false,
				"dest":        pc.Destination,
				"xver":        0,
				"serverNames": pc.ServerNames,
				"privateKey":  keys.PrivateKey,
				"shortIds":    []string{pc.ShortID},
			},
		},
		"sniffing": map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls"},
			"routeOnly":    true,
		},
	}

	outboundDirect := map[string]any{
		"protocol": "freedom",
		"tag":      "direct",
	}
	outboundBlock := map[string]any{
		"protocol": "blackhole",
		"tag":      "blocked",
	}

	cfg := xrayConfig{}
	cfg.Log.Loglevel = "warning"
	cfg.Inbounds = []any{inbound}
	cfg.Outbounds = []any{outboundDirect, outboundBlock}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(configPath, data, 0o644)
}

func installSystemd(pc PromptConfig) error {
	service := fmt.Sprintf(`[Unit]
Description=Xray Service
After=network.target nss-lookup.target

[Service]
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/local/bin/xray run -c /etc/xray/config.json
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
`)
	servicePath := filepath.Join("/etc/systemd/system", pc.ServiceName+".service")
	if err := os.WriteFile(servicePath, []byte(service), 0o644); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := runLogged(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := runLogged(ctx, "systemctl", "enable", "--now", pc.ServiceName); err != nil {
		return err
	}
	return nil
}

func openFirewallPorts(port int) error {
	// Try ufw
	if _, err := exec.LookPath("ufw"); err == nil {
		_ = runSilent("ufw", "allow", fmt.Sprintf("%d/tcp", port))
	}
	// Try firewalld
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		_ = runSilent("firewall-cmd", "--add-port", fmt.Sprintf("%d/tcp", port), "--permanent")
		_ = runSilent("firewall-cmd", "--reload")
	}
	// nftables/iptables best-effort
	if _, err := exec.LookPath("iptables"); err == nil {
		_ = runSilent("iptables", "-I", "INPUT", "-p", "tcp", "--dport", fmt.Sprintf("%d", port), "-j", "ACCEPT")
	}
	return nil
}

func enableBBR(ctx context.Context) error {
	// Check availability
	out, _ := exec.CommandContext(ctx, "bash", "-lc", "sysctl net.ipv4.tcp_available_congestion_control | awk -F' = ' '{print $2}'").CombinedOutput()
	if !bytes.Contains(out, []byte("bbr")) {
		return errors.New("BBR not available in kernel")
	}
	b := &strings.Builder{}
	b.WriteString("net.core.default_qdisc=fq\n")
	b.WriteString("net.ipv4.tcp_congestion_control=bbr\n")
	if err := os.WriteFile("/etc/sysctl.d/99-bbr.conf", []byte(b.String()), 0o644); err != nil {
		return err
	}
	if err := runLogged(ctx, "sysctl", "--system"); err != nil {
		return err
	}
	return nil
}

func discoverPublicAddress() string {
	// Try ip
	if ip := getDefaultInterfaceIP(); ip != "" {
		return ip
	}
	// Fallback to HTTP
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			b, _ := io.ReadAll(resp.Body)
			return strings.TrimSpace(string(b))
		}
	}
	return "<your-server-ip-or-domain>"
}

func getDefaultInterfaceIP() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifs {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				ip := ipnet.IP
				if ip == nil || ip.IsLoopback() {
					continue
				}
				ip = ip.To4()
				if ip == nil {
					continue
				}
				// Simple heuristic: prefer public
				if isPrivateIPv4(ip) {
					continue
				}
				return ip.String()
			}
		}
	}
	return ""
}

func isPrivateIPv4(ip net.IP) bool {
	privateBlocks := []string{
		"10.", "172.16.", "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "192.168.",
	}
	ipStr := ip.String()
	for _, p := range privateBlocks {
		if strings.HasPrefix(ipStr, p) {
			return true
		}
	}
	return false
}

func printStatusAndClientInfo(ctx context.Context, pc PromptConfig, keys RealityKeys) {
	status := "unknown"
	if err := runLogged(ctx, "systemctl", "is-active", pc.ServiceName); err == nil {
		status = "active"
	} else {
		status = "inactive"
	}

	addr := pc.AdvertisedAddress
	if addr == "" {
		addr = discoverPublicAddress()
	}

	uri := buildVLESSRealityURI(pc, keys, addr)

	fmt.Println("==== Setup Complete ====")
	fmt.Printf("Service: %s is %s\n", pc.ServiceName, status)
	fmt.Printf("Listen: %s:%d\n", "0.0.0.0", pc.Port)
	fmt.Printf("REALITY public key (pbk): %s\n", keys.PublicKey)
	fmt.Printf("REALITY shortId (sid): %s\n", pc.ShortID)
	fmt.Printf("Client UUID: %s\n", pc.ClientUUID)
	fmt.Printf("Decoy SNI: %s (dest %s)\n", pc.ServerNames[0], pc.Destination)
	fmt.Println()
	fmt.Println("Import link (VLESS REALITY, TCP, Vision):")
	fmt.Println(uri)
	fmt.Println()
	fmt.Println("How to use:")
	fmt.Printf("- macOS: Install 'V2RayXS' or 'Hiddify Next', import the link above.\n")
	fmt.Printf("- iOS: Install 'Shadowrocket' or 'Stash', add VLESS using link above.\n")
	fmt.Printf("- Android: Install 'v2rayNG' or 'Hiddify Next', import from clipboard/QR.\n")
	fmt.Printf("- Windows: Install 'v2rayN', add subscription from the link or QR.\n")
	fmt.Println()
	fmt.Println("Client parameters (if adding manually):")
	fmt.Printf("  Address: %s\n  Port: %d\n  UUID: %s\n  Flow: %s\n  Transport: TCP\n  Security: reality\n  SNI: %s\n  Public Key (pbk): %s\n  Short ID (sid): %s\n  Fingerprint (fp): %s\n",
		addr, pc.Port, pc.ClientUUID, pc.Flow, pc.ServerNames[0], keys.PublicKey, pc.ShortID, pc.Fingerprint)
	fmt.Println()
	fmt.Println("Notes:")
	fmt.Println("- Ensure your provider allows inbound TCP on the chosen port.")
	fmt.Println("- REALITY does not require a domain pointing to your server; clients use SNI.")
	fmt.Println("- If connection fails, try another decoy SNI like 'www.apple.com' or 'www.microsoft.com'.")
}

func buildVLESSRealityURI(pc PromptConfig, keys RealityKeys, addr string) string {
	// vless://uuid@host:port?type=tcp&security=reality&encryption=none&flow=xtls-rprx-vision&fp=chrome&pbk=PUBLIC&sni=NAME&sid=SHORT#label
	q := make([]string, 0, 10)
	appendKV := func(k, v string) { q = append(q, fmt.Sprintf("%s=%s", k, urlEncode(v))) }
	appendKV("type", "tcp")
	appendKV("security", "reality")
	appendKV("encryption", "none")
	if pc.Flow != "" {
		appendKV("flow", pc.Flow)
	}
	if pc.Fingerprint != "" {
		appendKV("fp", pc.Fingerprint)
	}
	appendKV("pbk", keys.PublicKey)
	appendKV("sni", pc.ServerNames[0])
	appendKV("sid", pc.ShortID)
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", pc.ClientUUID, addr, pc.Port, strings.Join(q, "&"), urlEncode("reality"))
}

func urlEncode(s string) string {
	replacer := strings.NewReplacer(
		" ", "%20",
		"#", "%23",
		"?", "%3F",
		"&", "%26",
		"=", "%3D",
	)
	return replacer.Replace(s)
}

func runLogged(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runSilent(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	return cmd.Run()
}

func fatal(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	fmt.Fprintln(os.Stderr, "Error:", msg)
	os.Exit(1)
}

// Security hardening helpers (not essential but nice to have)
// subtle.ConstantTimeCompare used to avoid accidental lints for unused import
var _ = subtle.ConstantTimeCompare
