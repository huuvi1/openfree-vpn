package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	ctrlAddr          = "127.0.0.1:17890"
	proxyHostPort     = "127.0.0.1:10808"
	defaultFeedURL    = "https://raw.githubusercontent.com/huuvi1/openfree-vpn/main/public/servers.json"
	oracleServerID    = "oracle-sg-official"
	oracleServerName  = "⭐ Oracle Singapore (Chính thức)"
	oracleAPIBaseURL  = "https://129.221.129.210:8443"
	oracleAPIKey      = "45ff5fd85f73382915ddc97d5688c0d892444270ea5af555"
	oracleCertSHA256  = "27727D3E453CD556E70B649F5BFE4769485D08937F499CE01F9D969E5EEBFAE5"
	oracleWGEndpoint  = "129.221.129.210:51820"
	oracleWGServerPub = "PvonV4baZOBp+5f8wbP3elSnVvV/8WLgHtcfIjCraXg="
	regInternetSettings = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

type ServerEntry struct {
	ID              string         `json:"id"`
	Name            string         `json:"name"`
	Protocol        string         `json:"protocol"`
	Host            string         `json:"host"`
	Port            int            `json:"port"`
	CountryCode     string         `json:"country_code"`
	CountryName     string         `json:"country_name"`
	LatencyMS       *int           `json:"latency_ms"`
	Score           int            `json:"score"`
	Source          string         `json:"source"`
	SingboxOutbound map[string]any `json:"singbox_outbound,omitempty"`
	RawConfig       string         `json:"raw_config,omitempty"`
	IsFavorite      bool           `json:"is_favorite,omitempty"`
}

type FeedResponse struct {
	Servers []ServerEntry `json:"servers"`
}

type Identity struct {
	DeviceID         string `json:"device_id"`
	PrivateKey       string `json:"private_key"`
	PublicKey        string `json:"public_key"`
	OracleAssignedIP string `json:"oracle_assigned_ip"`
	OracleEndpoint   string `json:"oracle_endpoint"`
	OracleServerPub  string `json:"oracle_server_pub"`
}

type OracleRegResponse struct {
	Endpoint        string   `json:"endpoint"`
	ServerPublicKey string   `json:"server_public_key"`
	AssignedIP      string   `json:"assigned_ip"`
	DNS             []string `json:"dns"`
	MTU             int      `json:"mtu"`
	Keepalive       int      `json:"keepalive"`
}

type AppState struct {
	mu           sync.Mutex
	dataDir      string
	singboxBin   string
	identity     Identity
	servers      []ServerEntry
	connected    bool
	connecting   bool
	activeServer *ServerEntry
	realPingMS   int
	lastError    string
	systemProxy  bool
	connectedAt  time.Time
	cmd          *exec.Cmd
}

func newAppState() (*AppState, error) {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		home, _ := os.UserHomeDir()
		appData = filepath.Join(home, ".config")
	}
	dir := filepath.Join(appData, "OpenFreeVPN")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	exePath, _ := os.Executable()
	singboxBin := filepath.Join(filepath.Dir(exePath), "sing-box.exe")
	if _, err := os.Stat(singboxBin); err != nil {
		if lp, err2 := exec.LookPath("sing-box.exe"); err2 == nil {
			singboxBin = lp
		}
	}
	s := &AppState{dataDir: dir, singboxBin: singboxBin}
	s.loadIdentity()
	s.servers = []ServerEntry{s.oracleServer()}
	return s, nil
}

func (s *AppState) identityPath() string {
	return filepath.Join(s.dataDir, "identity.json")
}

func (s *AppState) loadIdentity() {
	b, err := os.ReadFile(s.identityPath())
	if err == nil {
		_ = json.Unmarshal(b, &s.identity)
	}
}

func (s *AppState) saveIdentity() error {
	b, err := json.MarshalIndent(s.identity, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.identityPath(), b, 0o600)
}

func (s *AppState) ensureIdentity() error {
	if s.identity.DeviceID != "" && s.identity.PrivateKey != "" && s.identity.PublicKey != "" {
		return nil
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	rnd := make([]byte, 16)
	_, _ = rand.Read(rnd)
	s.identity.DeviceID = "win-" + hex.EncodeToString(rnd)
	s.identity.PrivateKey = base64.StdEncoding.EncodeToString(priv.Bytes())
	s.identity.PublicKey = base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	return s.saveIdentity()
}

func (s *AppState) oracleServer() ServerEntry {
	host := strings.Split(oracleWGEndpoint, ":")[0]
	return ServerEntry{
		ID:          oracleServerID,
		Name:        oracleServerName,
		Protocol:    "wireguard",
		Host:        host,
		Port:        51820,
		CountryCode: "SG",
		CountryName: "Singapore",
		Score:       9999999,
		Source:      "oracle_official",
		IsFavorite:  true,
	}
}

func pinnedOracleHTTPClient() *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Verified strictly by SHA-256 leaf fingerprint below
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("empty certificate chain")
				}
				sum := sha256.Sum256(rawCerts[0])
				actual := strings.ToUpper(hex.EncodeToString(sum[:]))
				if actual != oracleCertSHA256 {
					return fmt.Errorf("oracle cert SHA-256 mismatch: %s", actual)
				}
				return nil
			},
		},
	}
	return &http.Client{Transport: tr, Timeout: 12 * time.Second}
}

func (s *AppState) provisionOracle() error {
	if err := s.ensureIdentity(); err != nil {
		return err
	}
	if s.identity.OracleAssignedIP != "" && s.identity.OracleEndpoint != "" && s.identity.OracleServerPub != "" {
		return nil
	}
	body, _ := json.Marshal(map[string]string{
		"device_id":  s.identity.DeviceID,
		"public_key": s.identity.PublicKey,
	})
	req, _ := http.NewRequest(http.MethodPost, oracleAPIBaseURL+"/v1/peers/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Api-Key", oracleAPIKey)
	resp, err := pinnedOracleHTTPClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("oracle API HTTP %d: %s", resp.StatusCode, string(respBody))
	}
	var reg OracleRegResponse
	if err := json.Unmarshal(respBody, &reg); err != nil {
		return err
	}
	s.identity.OracleAssignedIP = reg.AssignedIP
	s.identity.OracleEndpoint = reg.Endpoint
	s.identity.OracleServerPub = reg.ServerPublicKey
	return s.saveIdentity()
}

func (s *AppState) refreshServers() error {
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(defaultFeedURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("feed HTTP %d", resp.StatusCode)
	}
	var feed FeedResponse
	if err := json.NewDecoder(resp.Body).Decode(&feed); err != nil {
		return err
	}
	list := make([]ServerEntry, 0, len(feed.Servers)+1)
	list = append(list, s.oracleServer())
	for _, srv := range feed.Servers {
		if srv.ID == oracleServerID {
			continue
		}
		list = append(list, srv)
	}
	s.mu.Lock()
	s.servers = list
	s.mu.Unlock()
	return nil
}

func setWindowsSystemProxy(enable bool) {
	if enable {
		_ = exec.Command("reg", "add", regInternetSettings, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f").Run()
		_ = exec.Command("reg", "add", regInternetSettings, "/v", "ProxyServer", "/t", "REG_SZ", "/d", proxyHostPort, "/f").Run()
		_ = exec.Command("reg", "add", regInternetSettings, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", "localhost;127.*;<local>", "/f").Run()
	} else {
		_ = exec.Command("reg", "add", regInternetSettings, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f").Run()
	}
}

func (s *AppState) buildSingboxConfig(srv ServerEntry) ([]byte, error) {
	cfg := map[string]any{
		"log": map[string]any{"level": "warn"},
		"dns": map[string]any{
			"servers": []map[string]any{
				{"type": "https", "tag": "remote_dns", "server": "1.1.1.1", "server_port": 443, "path": "/dns-query", "detour": "proxy"},
				{"type": "udp", "tag": "direct_dns", "server": "1.1.1.1", "server_port": 53},
			},
			"final":    "remote_dns",
			"strategy": "ipv4_only",
		},
		"inbounds": []map[string]any{
			{
				"type":        "mixed",
				"tag":         "mixed-in",
				"listen":      "127.0.0.1",
				"listen_port": 10808,
			},
		},
		"route": map[string]any{
			"default_domain_resolver": "direct_dns",
			"final":                   "proxy",
			"rules": []map[string]any{
				{"action": "sniff"},
				{"ip_is_private": true, "outbound": "direct"},
			},
		},
	}

	if srv.ID == oracleServerID {
		if err := s.provisionOracle(); err != nil {
			return nil, err
		}
		epHost := "129.221.129.210"
		epPort := 51820
		if h, pStr, err := net.SplitHostPort(s.identity.OracleEndpoint); err == nil {
			epHost = h
			if p, err2 := strconv.Atoi(pStr); err2 == nil {
				epPort = p
			}
		}
		cfg["endpoints"] = []map[string]any{
			{
				"type":        "wireguard",
				"tag":         "proxy",
				"system":      false,
				"mtu":         1380,
				"address":     []string{s.identity.OracleAssignedIP},
				"private_key": s.identity.PrivateKey,
				"peers": []map[string]any{
					{
						"address":                       epHost,
						"port":                          epPort,
						"public_key":                    s.identity.OracleServerPub,
						"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
						"persistent_keepalive_interval": 25,
					},
				},
			},
		}
		cfg["outbounds"] = []map[string]any{{"type": "direct", "tag": "direct"}}
	} else if srv.Protocol == "openvpn" {
		ep, err := parseOpenVpnEndpoint(srv)
		if err != nil {
			return nil, err
		}
		cfg["endpoints"] = []map[string]any{ep}
		cfg["outbounds"] = []map[string]any{{"type": "direct", "tag": "direct"}}
	} else if srv.SingboxOutbound != nil {
		outCopy := make(map[string]any, len(srv.SingboxOutbound))
		for k, v := range srv.SingboxOutbound {
			outCopy[k] = v
		}
		outCopy["tag"] = "proxy"
		cfg["outbounds"] = []any{outCopy, map[string]any{"type": "direct", "tag": "direct"}}
	} else {
		return nil, fmt.Errorf("server %s has no supported sing-box config", srv.Name)
	}

	return json.MarshalIndent(cfg, "", "  ")
}

func extractPem(ovpn, tag string) string {
	re := regexp.MustCompile(`(?is)<` + tag + `>\s*(.*?)\s*</` + tag + `>`)
	m := re.FindStringSubmatch(ovpn)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func parseOpenVpnEndpoint(srv ServerEntry) (map[string]any, error) {
	ca := extractPem(srv.RawConfig, "ca")
	if ca == "" {
		return nil, errors.New("ovpn missing <ca>")
	}
	cert := extractPem(srv.RawConfig, "cert")
	key := extractPem(srv.RawConfig, "key")
	network := "udp"
	cipher := ""
	auth := "SHA1"
	host := srv.Host
	port := srv.Port
	for _, line := range strings.Split(srv.RawConfig, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, ";") || strings.HasPrefix(l, "<") {
			continue
		}
		f := strings.Fields(l)
		switch strings.ToLower(f[0]) {
		case "proto":
			if len(f) > 1 && strings.HasPrefix(strings.ToLower(f[1]), "tcp") {
				network = "tcp"
			}
		case "remote":
			if len(f) > 1 {
				host = f[1]
			}
			if len(f) > 2 {
				if p, err := strconv.Atoi(f[2]); err == nil {
					port = p
				}
			}
		case "cipher":
			if len(f) > 1 {
				cipher = f[1]
			}
		case "auth":
			if len(f) > 1 {
				auth = f[1]
			}
		}
	}
	tlsObj := map[string]any{
		"certificate":            []string{ca},
		"remote_certificate_tls": "none",
		"certificate_profile":    "insecure",
		"version_min":            "1.0",
	}
	if cert != "" && key != "" {
		tlsObj["client_certificate"] = []string{cert}
		tlsObj["client_key"] = []string{key}
	}
	ep := map[string]any{
		"type":        "openvpn-client",
		"tag":         "proxy",
		"mode":        "tls",
		"server":      host,
		"server_port": port,
		"network":     network,
		"tls":         tlsObj,
		"auth":        auth,
	}
	if cipher != "" {
		ep["data_ciphers"] = []string{cipher}
		ep["data_ciphers_fallback"] = cipher
	}
	return ep, nil
}

func (s *AppState) stopProcessLocked() {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_, _ = s.cmd.Process.Wait()
	}
	s.cmd = nil
	if s.systemProxy {
		setWindowsSystemProxy(false)
		s.systemProxy = false
	}
	s.connected = false
	s.connecting = false
	s.activeServer = nil
	s.realPingMS = 0
}

func verifyProxyInternet(timeout time.Duration) (int, error) {
	proxyURL, _ := url.Parse("http://" + proxyHostPort)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   timeout,
	}
	start := time.Now()
	resp, err := client.Get("http://captive.apple.com/hotspot-detect.html")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		return int(time.Since(start).Milliseconds()), nil
	}
	return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
}

func (s *AppState) connectServer(serverID string, useSystemProxy bool) error {
	s.mu.Lock()
	var target *ServerEntry
	for i := range s.servers {
		if s.servers[i].ID == serverID {
			cp := s.servers[i]
			target = &cp
			break
		}
	}
	if target == nil {
		s.mu.Unlock()
		return errors.New("server not found")
	}
	s.stopProcessLocked()
	s.connecting = true
	s.lastError = ""
	s.activeServer = target
	s.mu.Unlock()

	cfgBytes, err := s.buildSingboxConfig(*target)
	if err != nil {
		s.mu.Lock()
		s.connecting = false
		s.activeServer = nil
		s.lastError = err.Error()
		s.mu.Unlock()
		return err
	}
	cfgPath := filepath.Join(s.dataDir, "runtime_config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		s.mu.Lock()
		s.connecting = false
		s.lastError = err.Error()
		s.mu.Unlock()
		return err
	}

	cmd := exec.Command(s.singboxBin, "run", "-c", cfgPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		s.mu.Lock()
		s.connecting = false
		s.activeServer = nil
		s.lastError = "Không chạy được sing-box.exe: " + err.Error()
		s.mu.Unlock()
		return err
	}

	s.mu.Lock()
	s.cmd = cmd
	s.mu.Unlock()

	time.Sleep(600 * time.Millisecond)
	rtt, verr := verifyProxyInternet(7 * time.Second)
	if verr != nil {
		s.mu.Lock()
		s.stopProcessLocked()
		s.lastError = "Không vào được Internet qua " + target.Name + ": " + verr.Error()
		s.mu.Unlock()
		return fmt.Errorf("%s", s.lastError)
	}

	s.mu.Lock()
	s.connecting = false
	s.connected = true
	s.realPingMS = rtt
	s.connectedAt = time.Now()
	if useSystemProxy {
		setWindowsSystemProxy(true)
		s.systemProxy = true
	}
	s.mu.Unlock()
	return nil
}

func (s *AppState) pingAndPrune() (alive int, removed int) {
	s.mu.Lock()
	snapshot := make([]ServerEntry, len(s.servers))
	copy(snapshot, s.servers)
	activeID := ""
	if s.activeServer != nil {
		activeID = s.activeServer.ID
	}
	s.mu.Unlock()

	type res struct {
		srv ServerEntry
		ok  bool
	}
	out := make(chan res, len(snapshot))
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	for _, srv := range snapshot {
		wg.Add(1)
		go func(sv ServerEntry) {
			defer wg.Done()
			if sv.ID == oracleServerID || sv.ID == activeID {
				out <- res{sv, true}
				return
			}
			sem <- struct{}{}
			defer func() { <-sem }()
			if sv.Protocol == "hysteria2" || sv.Protocol == "wireguard" {
				if _, err := net.LookupHost(sv.Host); err != nil {
					out <- res{sv, false}
					return
				}
				out <- res{sv, true}
				return
			}
			start := time.Now()
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(sv.Host, strconv.Itoa(sv.Port)), 2*time.Second)
			if err != nil {
				out <- res{sv, false}
				return
			}
			_ = conn.Close()
			ms := int(time.Since(start).Milliseconds())
			if ms < 1 {
				ms = 1
			}
			sv.LatencyMS = &ms
			out <- res{sv, true}
		}(srv)
	}
	go func() {
		wg.Wait()
		close(out)
	}()

	kept := make([]ServerEntry, 0, len(snapshot))
	for r := range out {
		if r.ok {
			kept = append(kept, r.srv)
			alive++
		} else {
			removed++
		}
	}
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].ID == oracleServerID {
			return true
		}
		if kept[j].ID == oracleServerID {
			return false
		}
		li, lj := 999999, 999999
		if kept[i].LatencyMS != nil {
			li = *kept[i].LatencyMS
		}
		if kept[j].LatencyMS != nil {
			lj = *kept[j].LatencyMS
		}
		return li < lj
	})

	s.mu.Lock()
	s.servers = kept
	s.mu.Unlock()
	return alive, removed
}

func withCORS(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func openBrowser(u string) {
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
}

const dashboardHTML = `<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenFreeVPN for Windows</title>
<style>
  body{margin:0;background:#0b1120;color:#f1f5f9;font-family:-apple-system,Segoe UI,Roboto,sans-serif;display:flex;justify-content:center;padding:28px 16px}
  .card{max-width:640px;width:100%;background:#111827;border:1px solid #1e293b;border-radius:18px;padding:24px}
  h1{margin:0 0 6px;color:#38bdf8;font-size:1.5rem}
  .sub{color:#94a3b8;font-size:.9rem;margin-bottom:20px}
  .status{display:inline-block;padding:6px 12px;border-radius:999px;font-weight:600;font-size:.85rem;background:#1e293b}
  .on{background:#064e3b;color:#6ee7b7}.off{background:#1e293b;color:#cbd5e1}.err{background:#7f1d1d;color:#fecaca}
  select,button{width:100%;padding:12px 14px;border-radius:12px;border:1px solid #334155;background:#0f172a;color:#f1f5f9;font-size:.95rem;margin-top:10px;box-sizing:border-box}
  button{cursor:pointer;font-weight:600;border:none;background:#0284c7}
  button.disc{background:#dc2626}
  button.sec{background:#1e293b;border:1px solid #334155}
  .row{display:flex;gap:10px;align-items:center;margin-top:12px}
  .chk{display:flex;align-items:center;gap:8px;margin-top:12px;color:#cbd5e1;font-size:.9rem}
  .chk input{width:auto;margin:0}
  #msg{margin-top:14px;color:#94a3b8;font-size:.88rem;white-space:pre-wrap}
</style>
</head>
<body>
<div class="card">
  <h1>OpenFreeVPN · Windows</h1>
  <div class="sub">Proxy nội bộ: <code>http://127.0.0.1:10808</code> (HTTP / SOCKS5) · Dùng kèm Chrome/Edge Extension</div>
  <div><span id="badge" class="status off">Chưa kết nối</span></div>
  <select id="srv"></select>
  <label class="chk"><input type="checkbox" id="sysProxy" checked> Bật Proxy hệ thống Windows (áp dụng cho cả máy, tự tắt khi Ngắt)</label>
  <button id="btnConn" onclick="toggleConn()">Kết nối</button>
  <div class="row">
    <button class="sec" onclick="refreshList()">Làm mới nguồn</button>
    <button class="sec" onclick="pingPrune()">Test ping &amp; Lọc chết</button>
  </div>
  <div id="msg"></div>
</div>
<script>
let isConnected=false;
async function loadStatus(){
  const r=await fetch('/api/status'); const d=await r.json();
  isConnected=d.connected;
  const b=document.getElementById('badge'), btn=document.getElementById('btnConn');
  if(d.connected){b.className='status on';b.textContent='Đã kết nối · '+d.active_server.name+' ('+d.real_ping_ms+' ms)';btn.className='disc';btn.textContent='Ngắt kết nối';}
  else if(d.connecting){b.className='status off';b.textContent='Đang kết nối...';btn.disabled=true;}
  else if(d.last_error){b.className='status err';b.textContent='Lỗi kết nối';btn.className='';btn.textContent='Kết nối';btn.disabled=false;document.getElementById('msg').textContent=d.last_error;}
  else{b.className='status off';b.textContent='Chưa kết nối';btn.className='';btn.textContent='Kết nối';btn.disabled=false;}
}
async function loadServers(refresh=false){
  const r=await fetch('/api/servers'+(refresh?'?refresh=1':'')); const d=await r.json();
  const sel=document.getElementById('srv'); const prev=sel.value; sel.innerHTML='';
  d.servers.forEach(s=>{
    const opt=document.createElement('option'); opt.value=s.id;
    const p=s.latency_ms?s.latency_ms+'ms':'--';
    opt.textContent='['+s.protocol.toUpperCase()+'] '+s.name+' ('+p+')';
    sel.appendChild(opt);
  });
  if(prev) sel.value=prev;
  document.getElementById('msg').textContent='Tổng '+d.servers.length+' máy chủ sẵn sàng.';
}
async function toggleConn(){
  document.getElementById('msg').textContent=isConnected?'Đang ngắt kết nối...':'Đang kết nối & xác thực Internet thật...';
  if(isConnected){await fetch('/api/disconnect',{method:'POST'});}
  else{
    const r=await fetch('/api/connect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({server_id:document.getElementById('srv').value,system_proxy:document.getElementById('sysProxy').checked})});
    const d=await r.json(); document.getElementById('msg').textContent=r.ok?('Thành công! Ping thật: '+d.real_ping_ms+' ms'):d.error;
  }
  loadStatus();
}
async function refreshList(){await loadServers(true);}
async function pingPrune(){
  document.getElementById('msg').textContent='Đang đo ping & lọc máy chủ chết...';
  const r=await fetch('/api/ping-prune',{method:'POST'}); const d=await r.json();
  await loadServers(false);
  document.getElementById('msg').textContent='Xong: giữ '+d.alive+' máy chủ sống, đã loại '+d.removed+' máy chủ chết.';
}
loadServers(true).then(loadStatus); setInterval(loadStatus,3000);
</script>
</body>
</html>`

func main() {
	noBrowser := flag.Bool("no-browser", false, "Do not open dashboard automatically")
	flag.Parse()

	state, err := newAppState()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Init error:", err)
		os.Exit(1)
	}
	go func() { _ = state.refreshServers() }()

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(dashboardHTML))
	})
	mux.HandleFunc("/api/status", withCORS(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()
		writeJSON(w, 200, map[string]any{
			"connected":     state.connected,
			"connecting":    state.connecting,
			"active_server": state.activeServer,
			"real_ping_ms":  state.realPingMS,
			"proxy_address": proxyHostPort,
			"system_proxy":  state.systemProxy,
			"last_error":    state.lastError,
			"server_count":  len(state.servers),
			"oracle_ip":     state.identity.OracleAssignedIP,
		})
	}))
	mux.HandleFunc("/api/servers", withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("refresh") == "1" {
			if err := state.refreshServers(); err != nil {
				writeJSON(w, 502, map[string]any{"error": err.Error(), "servers": state.servers})
				return
			}
		}
		state.mu.Lock()
		list := make([]ServerEntry, len(state.servers))
		copy(list, state.servers)
		state.mu.Unlock()
		// Strip bulky raw configs from UI JSON
		for i := range list {
			list[i].SingboxOutbound = nil
			list[i].RawConfig = ""
		}
		writeJSON(w, 200, map[string]any{"servers": list})
	}))
	mux.HandleFunc("/api/ping-prune", withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method_not_allowed"})
			return
		}
		alive, removed := state.pingAndPrune()
		writeJSON(w, 200, map[string]any{"alive": alive, "removed": removed})
	}))
	mux.HandleFunc("/api/connect", withCORS(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]any{"error": "method_not_allowed"})
			return
		}
		var req struct {
			ServerID    string `json:"server_id"`
			SystemProxy bool   `json:"system_proxy"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": "invalid_json"})
			return
		}
		if req.ServerID == "" {
			req.ServerID = oracleServerID
		}
		if err := state.connectServer(req.ServerID, req.SystemProxy); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		state.mu.Lock()
		ping := state.realPingMS
		srv := state.activeServer
		state.mu.Unlock()
		writeJSON(w, 200, map[string]any{"status": "connected", "real_ping_ms": ping, "server": srv})
	}))
	mux.HandleFunc("/api/disconnect", withCORS(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		state.stopProcessLocked()
		state.mu.Unlock()
		writeJSON(w, 200, map[string]any{"status": "disconnected"})
	}))

	// Graceful shutdown cleans up sing-box.exe and restores Windows proxy
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		state.mu.Lock()
		state.stopProcessLocked()
		state.mu.Unlock()
		os.Exit(0)
	}()

	fmt.Printf("OpenFreeVPN Desktop running at http://%s (local proxy: %s)\n", ctrlAddr, proxyHostPort)
	if !*noBrowser {
		openBrowser("http://" + ctrlAddr)
	}
	if err := http.ListenAndServe(ctrlAddr, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
