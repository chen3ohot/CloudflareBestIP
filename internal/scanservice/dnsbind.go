package scanservice

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DNS autobind: after a CDN scan finishes, pick the fastest candidates, verify
// each against a real Cloudflare edge request for a specific hostname, and
// write the verified ones into A records on a set of hostnames.
//
// Config lives in <userConfigDir>/CloudflareBestIP/dns-autobind.json so it can
// be managed without touching the UI settings schema. Credentials are read
// from the same file (mode 0600) or from DNS_AUTOBIND_CF_TOKEN.

const dnsBindConfigName = "dns-autobind.json"

type dnsBindConfig struct {
	Enabled bool `json:"enabled"`

	// CF API credentials. If Token is empty, Email+Key are used.
	Token string `json:"token"`
	Email string `json:"email"`
	Key   string `json:"key"`
	Zone  string `json:"zone"`

	// What to verify candidates against. Mirrors the XBoard node settings:
	// TLS SNI and HTTP Host are both VerifyHost, and VerifyPath is the ws path.
	VerifyHost string `json:"verifyHost"`
	VerifyPath string `json:"verifyPath"`

	// Hostnames to write, in order. Each gets its own A record with the best
	// remaining verified IP.
	Hostnames []string `json:"hostnames"`

	// How many results to consider before giving up.
	MaxCandidates int `json:"maxCandidates"`

	// TTL for the written records. 1 = auto.
	TTL int `json:"ttl"`

	// DryRun writes nothing and only reports what would happen.
	DryRun bool `json:"dryRun"`

	// Proxied controls the orange-cloud flag for written records.
	Proxied bool `json:"proxied"`
}

type dnsBindResult struct {
	Enabled    bool              `json:"enabled"`
	DryRun     bool              `json:"dryRun"`
	Updated    bool              `json:"updated"`
	Message    string            `json:"message"`
	Verified   []string          `json:"verified"`
	Written    map[string]string `json:"written,omitempty"`
	RolledBack bool              `json:"rolledBack,omitempty"`
}

// DNSBindSettings is the UI-facing view of dns-autobind.json. Secrets are
// write-only: GetDNSBindSettings reports whether credentials are present but
// never returns them.
type DNSBindSettings struct {
	Enabled        bool     `json:"enabled"`
	Configured     bool     `json:"configured"`
	Zone           string   `json:"zone"`
	VerifyHost     string   `json:"verifyHost"`
	VerifyPath     string   `json:"verifyPath"`
	Hostnames      []string `json:"hostnames"`
	MaxCandidates  int      `json:"maxCandidates"`
	TTL            int      `json:"ttl"`
	DryRun         bool     `json:"dryRun"`
	Proxied        bool     `json:"proxied"`
	ConfigPath     string   `json:"configPath"`
	HasCredentials bool     `json:"hasCredentials"`
}

// DNSBindSettingsUpdate is what the UI submits. Empty credentials leave the
// stored ones untouched.
type DNSBindSettingsUpdate struct {
	Enabled       bool     `json:"enabled"`
	Token         string   `json:"token"`
	Email         string   `json:"email"`
	Key           string   `json:"key"`
	Zone          string   `json:"zone"`
	VerifyHost    string   `json:"verifyHost"`
	VerifyPath    string   `json:"verifyPath"`
	Hostnames     []string `json:"hostnames"`
	MaxCandidates int      `json:"maxCandidates"`
	TTL           int      `json:"ttl"`
	DryRun        bool     `json:"dryRun"`
	Proxied       bool     `json:"proxied"`
}

// GetDNSBindSettings returns the DNS autobind configuration for the UI.
func (s *ScanService) GetDNSBindSettings() (DNSBindSettings, error) {
	cfg, err := loadDNSBindConfig()
	if err != nil {
		return DNSBindSettings{}, err
	}
	path, _ := s.dnsBindConfigPath()
	configured := cfg.Enabled
	hasCreds := strings.TrimSpace(cfg.Token) != "" ||
		(strings.TrimSpace(cfg.Email) != "" && strings.TrimSpace(cfg.Key) != "")
	hostnames := append([]string(nil), cfg.Hostnames...)
	if hostnames == nil {
		hostnames = []string{}
	}
	return DNSBindSettings{
		Enabled:        cfg.Enabled,
		Configured:     configured,
		Zone:           cfg.Zone,
		VerifyHost:     cfg.VerifyHost,
		VerifyPath:     cfg.VerifyPath,
		Hostnames:      hostnames,
		MaxCandidates:  cfg.MaxCandidates,
		TTL:            cfg.TTL,
		DryRun:         cfg.DryRun,
		Proxied:        cfg.Proxied,
		ConfigPath:     path,
		HasCredentials: hasCreds,
	}, nil
}

// SaveDNSBindSettings writes the DNS autobind configuration. Empty token/email/
// key fields keep whatever is already on disk so the UI never has to echo
// secrets back.
func (s *ScanService) SaveDNSBindSettings(update DNSBindSettingsUpdate) (DNSBindSettings, error) {
	prev, err := loadDNSBindConfig()
	if err != nil {
		return DNSBindSettings{}, err
	}
	cfg := prev
	cfg.Enabled = update.Enabled
	cfg.Zone = strings.TrimSpace(update.Zone)
	cfg.VerifyHost = strings.TrimSpace(update.VerifyHost)
	cfg.VerifyPath = strings.TrimSpace(update.VerifyPath)
	cfg.MaxCandidates = update.MaxCandidates
	cfg.TTL = update.TTL
	cfg.DryRun = update.DryRun
	cfg.Proxied = update.Proxied
	cfg.Hostnames = make([]string, 0, len(update.Hostnames))
	for _, h := range update.Hostnames {
		h = strings.TrimSpace(h)
		if h != "" {
			cfg.Hostnames = append(cfg.Hostnames, h)
		}
	}
	if strings.TrimSpace(update.Token) != "" {
		cfg.Token = strings.TrimSpace(update.Token)
	}
	if strings.TrimSpace(update.Email) != "" {
		cfg.Email = strings.TrimSpace(update.Email)
	}
	if strings.TrimSpace(update.Key) != "" {
		cfg.Key = strings.TrimSpace(update.Key)
	}

	if cfg.Enabled {
		if err := cfg.valid(); err != nil {
			return DNSBindSettings{}, err
		}
	}

	path, err := s.dnsBindConfigPath()
	if err != nil {
		return DNSBindSettings{}, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return DNSBindSettings{}, err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return DNSBindSettings{}, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return DNSBindSettings{}, err
	}
	return s.GetDNSBindSettings()
}

func (s *ScanService) dnsBindConfigPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "CloudflareBestIP", dnsBindConfigName), nil
}

func loadDNSBindConfig() (dnsBindConfig, error) {
	var cfg dnsBindConfig
	path, err := (&ScanService{}).dnsBindConfigPath()
	if err != nil {
		return cfg, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("dns-autobind.json 解析失败: %w", err)
	}
	if strings.TrimSpace(cfg.Token) == "" {
		cfg.Token = strings.TrimSpace(os.Getenv("DNS_AUTOBIND_CF_TOKEN"))
	}
	if strings.TrimSpace(cfg.Email) == "" {
		cfg.Email = strings.TrimSpace(os.Getenv("DNS_AUTOBIND_CF_EMAIL"))
	}
	if strings.TrimSpace(cfg.Key) == "" {
		cfg.Key = strings.TrimSpace(os.Getenv("DNS_AUTOBIND_CF_KEY"))
	}
	return cfg, nil
}

func (c dnsBindConfig) valid() error {
	if !c.Enabled {
		return errors.New("dns autobind 未启用")
	}
	if strings.TrimSpace(c.Zone) == "" {
		return errors.New("zone 未配置")
	}
	if strings.TrimSpace(c.VerifyHost) == "" {
		return errors.New("verifyHost 未配置")
	}
	if len(c.Hostnames) == 0 {
		return errors.New("hostnames 未配置")
	}
	if strings.TrimSpace(c.Token) == "" && (strings.TrimSpace(c.Email) == "" || strings.TrimSpace(c.Key) == "") {
		return errors.New("CF 凭据未配置（token 或 email+key）")
	}
	return nil
}

// verifyEdgeCandidate makes a real TLS request to ip:port with SNI=verifyHost
// and Host=verifyHost, and accepts it only when the response is served by
// Cloudflare. A plain TCP connect is not enough: tunnel endpoints answer TCP
// but never reach the edge.
func verifyEdgeCandidate(ctx context.Context, ip string, port int, cfg dnsBindConfig) (bool, string) {
	if port <= 0 {
		port = 443
	}
	host := strings.TrimSpace(cfg.VerifyHost)
	path := strings.TrimSpace(cfg.VerifyPath)
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	tr := &http.Transport{
		Proxy: nil, // never route verification through HTTP(S)_PROXY
		DialContext: (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSClientConfig: &tls.Config{
			ServerName: host,
			// We authenticate by hostname below; the candidate may serve a
			// Cloudflare edge cert for a different zone, so check the name
			// ourselves instead of trusting the system store.
			InsecureSkipVerify: true, //nolint:gosec
		},
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Timeout:   12 * time.Second,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	// Point the request at the candidate IP but keep the public hostname in
	// SNI and in the Host header, exactly like a ClientHello for that node.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return false, "构造请求失败: " + err.Error()
	}
	req.Host = host
	req.URL.Host = addr
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; dns-autobind/1.0)")

	resp, err := client.Do(req)
	if err != nil {
		return false, "连接失败: " + err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		if err := resp.TLS.PeerCertificates[0].VerifyHostname(host); err != nil {
			return false, "证书主机名不匹配: " + err.Error()
		}
	}

	// Cloudflare edge always sets both of these. A tunnel endpoint that is
	// not forwarding to CF will not.
	server := strings.ToLower(resp.Header.Get("Server"))
	ray := resp.Header.Get("Cf-Ray")
	if !strings.Contains(server, "cloudflare") || strings.TrimSpace(ray) == "" {
		return false, fmt.Sprintf("不是 Cloudflare 边缘响应 (server=%q cf-ray=%q status=%d)", server, ray, resp.StatusCode)
	}
	return true, fmt.Sprintf("status=%d cf-ray=%s", resp.StatusCode, ray)
}

// dnsBindCF does the Cloudflare DNS record work.
type dnsBindCF struct {
	cfg dnsBindConfig
	hc  *http.Client
}

func newDNSBindCF(cfg dnsBindConfig) *dnsBindCF {
	return &dnsBindCF{cfg: cfg, hc: &http.Client{Timeout: 20 * time.Second}}
}

func (c *dnsBindCF) authHeaders(req *http.Request) {
	if strings.TrimSpace(c.cfg.Token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(c.cfg.Token))
		return
	}
	req.Header.Set("X-Auth-Email", strings.TrimSpace(c.cfg.Email))
	req.Header.Set("X-Auth-Key", strings.TrimSpace(c.cfg.Key))
}

type cfDNSRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
}

func (c *dnsBindCF) listA(hostname string) ([]cfDNSRecord, error) {
	url := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records?type=A&name=%s",
		c.cfg.Zone, hostname)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	c.authHeaders(req)
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Success bool          `json:"success"`
		Errors  []interface{} `json:"errors"`
		Result  []cfDNSRecord `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if !out.Success {
		return nil, fmt.Errorf("CF 查询失败: %v", out.Errors)
	}
	return out.Result, nil
}

func (c *dnsBindCF) writeA(hostname, ip string) error {
	ttl := c.cfg.TTL
	if ttl <= 0 {
		ttl = 1
	}
	body := map[string]any{
		"type":    "A",
		"name":    hostname,
		"content": ip,
		"ttl":     ttl,
		"proxied": c.cfg.Proxied,
	}
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}

	existing, err := c.listA(hostname)
	if err != nil {
		return err
	}

	var req *http.Request
	if len(existing) > 0 {
		req, err = http.NewRequest(http.MethodPut,
			fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", c.cfg.Zone, existing[0].ID),
			strings.NewReader(string(payload)))
	} else {
		req, err = http.NewRequest(http.MethodPost,
			fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", c.cfg.Zone),
			strings.NewReader(string(payload)))
	}
	if err != nil {
		return err
	}
	c.authHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct {
		Success bool          `json:"success"`
		Errors  []interface{} `json:"errors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if !out.Success {
		return fmt.Errorf("CF 写入失败: %v", out.Errors)
	}
	return nil
}

// runDNSBind executes the whole pipeline after a scan. It is fail-open: any
// error is reported in the result and never fails the scan.
func (s *ScanService) runDNSBind(ctx context.Context, results []ScanResult) *dnsBindResult {
	res := &dnsBindResult{}
	cfg, err := loadDNSBindConfig()
	if err != nil {
		res.Message = err.Error()
		return res
	}
	res.Enabled = cfg.Enabled
	res.DryRun = cfg.DryRun
	if !cfg.Enabled {
		return res
	}

	// Rank: qualified first, then download speed desc, then latency asc.
	cands := make([]ScanResult, 0, len(results))
	for _, r := range results {
		if strings.TrimSpace(r.IP) == "" {
			continue
		}
		cands = append(cands, r)
	}
	if len(cands) == 0 {
		res.Message = "没有扫描结果"
		return res
	}

	// Sort highest speed first; if speed is unavailable fall back to latency.
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].DownloadSpeed != cands[j].DownloadSpeed {
			return cands[i].DownloadSpeed > cands[j].DownloadSpeed
		}
		li, lj := cands[i].LatencyMS, cands[j].LatencyMS
		if li == 0 {
			li = 1 << 30
		}
		if lj == 0 {
			lj = 1 << 30
		}
		return li < lj
	})

	limit := cfg.MaxCandidates
	if limit <= 0 {
		limit = 60
	}
	if limit > len(cands) {
		limit = len(cands)
	}

	type verified struct {
		ip   string
		port int
		note string
	}
	pool := make([]verified, 0, len(cfg.Hostnames))
	// Try candidates until we have one verified IP per hostname.
	for _, c := range cands[:limit] {
		if ctx.Err() != nil {
			break
		}
		if len(pool) >= len(cfg.Hostnames) {
			break
		}
		ok, note := verifyEdgeCandidate(ctx, c.IP, c.Port, cfg)
		if !ok {
			continue
		}
		pool = append(pool, verified{ip: c.IP, port: c.Port, note: note})
	}

	if len(pool) == 0 {
		res.Message = fmt.Sprintf("前 %d 个候选中无一通过边缘验证", limit)
		return res
	}
	for _, p := range pool {
		res.Verified = append(res.Verified, fmt.Sprintf("%s (%s)", p.ip, p.note))
	}

	cf := newDNSBindCF(cfg)
	written := make(map[string]string, len(cfg.Hostnames))

	if cfg.DryRun {
		for i, host := range cfg.Hostnames {
			ip := ""
			if i < len(pool) {
				ip = pool[i].ip
			} else if len(pool) > 0 {
				ip = pool[len(pool)-1].ip
			}
			if ip != "" {
				written[host] = ip
			}
		}
		res.Written = written
		res.Message = "dry-run：未写入，以下为将要写入的记录"
		return res
	}

	// Snapshot old values for rollback, then write.
	old := make(map[string]string, len(cfg.Hostnames))
	for _, host := range cfg.Hostnames {
		if recs, err := cf.listA(host); err == nil && len(recs) > 0 {
			old[host] = recs[0].Content
		}
	}

	writeErr := error(nil)
	for i, host := range cfg.Hostnames {
		ip := ""
		if i < len(pool) {
			ip = pool[i].ip
		} else {
			ip = pool[len(pool)-1].ip
		}
		if ip == "" {
			continue
		}
		if err := cf.writeA(host, ip); err != nil {
			writeErr = fmt.Errorf("%s: %w", host, err)
			break
		}
		written[host] = ip
	}

	if writeErr != nil {
		// Roll back what we already changed.
		rolledBack := false
		for host := range written {
			if prev, ok := old[host]; ok && prev != "" {
				if err := cf.writeA(host, prev); err == nil {
					rolledBack = true
				}
			}
		}
		res.RolledBack = rolledBack
		res.Message = "写入失败: " + writeErr.Error()
		return res
	}

	// Read back each record to confirm it sticks.
	for host, ip := range written {
		recs, err := cf.listA(host)
		if err != nil || len(recs) == 0 || recs[0].Content != ip {
			res.Message = fmt.Sprintf("%s 回读不一致: 期望 %s 实际 %v", host, ip, recs)
			return res
		}
	}

	res.Written = written
	res.Updated = true
	res.Message = fmt.Sprintf("已写入 %d 条记录", len(written))
	return res
}

func formatDNSBindLog(res *dnsBindResult) string {
	if res == nil {
		return ""
	}
	if res.Updated {
		parts := make([]string, 0, len(res.Written))
		for host, ip := range res.Written {
			parts = append(parts, fmt.Sprintf("%s→%s", host, ip))
		}
		sort.Strings(parts)
		return "DNS 自动绑定: " + res.Message + " " + strings.Join(parts, " ")
	}
	if res.DryRun {
		parts := make([]string, 0, len(res.Written))
		for host, ip := range res.Written {
			parts = append(parts, fmt.Sprintf("%s→%s", host, ip))
		}
		sort.Strings(parts)
		return "DNS 自动绑定[dry-run]: " + strings.Join(parts, " ")
	}
	if res.Message == "" {
		return "DNS 自动绑定完成"
	}
	return "DNS 自动绑定: " + res.Message
}
