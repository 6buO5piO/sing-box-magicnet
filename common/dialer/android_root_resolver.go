//go:build android

package dialer

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Root resolver: resolves logical Android network names (capability names
// such as "mms", the pseudo name "default", or APN names such as "ctnet")
// into Android network handles / netIds by parsing `dumpsys connectivity` on
// the device.
//
// This is designed for root daemons that run outside the app sandbox (e.g.
// MagicNet): such processes cannot reach ConnectivityManager, but they can
// execute dumpsys and bind through the netd client.
//
// dumpsys connectivity (Android 14-16) exposes everything needed per network:
//
//	Active default network: 103
//	  NetworkAgentInfo{network{103}  handle{445787328525}  ni{MOBILE[NR]
//	  CONNECTED extra: ctnet} ...  nc{[ Transports: CELLULAR Capabilities:
//	  SUPL&IA&XCAP&INTERNET&... ]} ...
//
// The resolver is registered automatically on Android builds; failure to
// resolve (network absent, dumpsys blocked, format change) degrades to
// "no binding" with a one-line stderr note instead of failing the dial.

const rootResolverTTL = 20 * time.Second

var (
	rootResolveMu     sync.Mutex
	rootResolveBlocks []apnNetBlock
	rootDefaultNetId  int32
	rootResolveExpiry time.Time
	rootResolverNoted sync.Once
)

func init() {
	AndroidNetworkHandleResolver = rootResolveHandle
	AndroidNetworkNetIdResolver = rootResolveNetId
}

// apnDumpToken maps a resolver name to the capability token printed by
// NetworkCapabilities.toString() in dumpsys connectivity.
var apnDumpToken = map[string]string{
	"mms":        "MMS",
	"supl":       "SUPL",
	"cbs":        "CBS",
	"dun":        "DUN",
	"ims":        "IMS",
	"xcap":       "XCAP",
	"enterprise": "ENTERPRISE",
	"ia":         "IA",
}

// netidFromEnv allows pinning name->netId without relying on dumpsys
// parsing: SING_BOX_APN_NETID_MAP="mms=102,default=101,ctwap=103".
func netidFromEnv(name string) (int32, bool) {
	raw := os.Getenv("SING_BOX_APN_NETID_MAP")
	if raw == "" {
		return 0, false
	}
	for _, pair := range strings.Split(raw, ",") {
		kv := strings.SplitN(strings.TrimSpace(pair), "=", 2)
		if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), name) {
			if n, err := strconv.Atoi(strings.TrimSpace(kv[1])); err == nil && n > 0 {
				return int32(n), true
			}
		}
	}
	return 0, false
}

type apnNetBlock struct {
	netId      int32
	handle     int64
	extra      string
	caps       []string
	transports []string
}

var (
	reNetId      = regexp.MustCompile(`network\{(\d+)\}`)
	reHandle     = regexp.MustCompile(`handle\{(\d+)\}`)
	reDefault    = regexp.MustCompile(`(?m)^\s*(?:Active|Current) default network:\s*(\d+)`)
	reExtra      = regexp.MustCompile(`extra:\s*([a-zA-Z0-9._-]+)`)
	reCaps       = regexp.MustCompile(`(?i)Capabilities:\s*([^\r\n]*)`)
	reTransports = regexp.MustCompile(`(?i)Transports:\s*(.*?)\s+Capabilities:`)
)

// parseDumpsysConnectivity extracts per-network blocks: netId, handle, the
// `extra: <apn>` label from the NetworkInfo line, and the capability tokens.
func parseDumpsysConnectivity(dump string) (blocks []apnNetBlock, defaultNetId int32) {
	if m := reDefault.FindStringSubmatch(dump); m != nil {
		if n, err := strconv.ParseInt(m[1], 10, 64); err == nil && n > 0 && n <= 0x7FFFFFFF {
			defaultNetId = int32(n)
		}
	}
	parts := strings.Split(dump, "NetworkAgentInfo{")
	for _, part := range parts[1:] {
		// keep the block bounded: NAI dumps are large, the useful fields are near
		if len(part) > 8000 {
			part = part[:8000]
		}
		blk := apnNetBlock{}
		if m := reNetId.FindStringSubmatch(part); m != nil {
			if n, err := strconv.ParseInt(m[1], 10, 64); err == nil && n > 0 && n <= 0x7FFFFFFF {
				blk.netId = int32(n)
			}
		}
		if blk.netId <= 0 {
			continue
		}
		if m := reHandle.FindStringSubmatch(part); m != nil {
			if h, err := strconv.ParseInt(m[1], 10, 64); err == nil && h > 0 {
				blk.handle = h
			}
		}
		if m := reExtra.FindStringSubmatch(part); m != nil {
			blk.extra = strings.ToLower(m[1])
		}
		if c := reCaps.FindStringSubmatch(part); c != nil {
			for _, t := range strings.Split(strings.ToUpper(c[1]), "&") {
				if t = strings.TrimSpace(t); t != "" {
					blk.caps = append(blk.caps, t)
				}
			}
		}
		if t := reTransports.FindStringSubmatch(part); t != nil {
			// transports are |- or space separated ("Transports: CELLULAR")
			for _, tt := range strings.Fields(strings.ToUpper(t[1])) {
				for _, piece := range strings.Split(tt, "|") {
					if piece = strings.TrimSpace(piece); piece != "" {
						blk.transports = append(blk.transports, piece)
					}
				}
			}
		}
		blocks = append(blocks, blk)
	}
	return blocks, defaultNetId
}

func blockHasCapability(blk apnNetBlock, token string) bool {
	if token == "" {
		return false
	}
	hasCellular := false
	hasToken := false
	for _, t := range blk.transports {
		if t == "CELLULAR" {
			hasCellular = true
		}
	}
	for _, t := range blk.caps {
		if t == token {
			hasToken = true
		}
	}
	return hasCellular && hasToken
}

// dumpsysConnectivity runs dumpsys connectivity with a timeout (root daemons
// may execute it; it lives in /system/bin).
func dumpsysConnectivity() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "dumpsys", "connectivity").Output()
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// refreshRootBlocks re-parses the dump when the snapshot is stale.
func refreshRootBlocks() ([]apnNetBlock, int32) {
	rootResolveMu.Lock()
	defer rootResolveMu.Unlock()
	if time.Now().Before(rootResolveExpiry) {
		return rootResolveBlocks, rootDefaultNetId
	}
	rootResolveExpiry = time.Now().Add(rootResolverTTL)
	rootResolveBlocks = nil
	rootDefaultNetId = 0
	dump, err := dumpsysConnectivity()
	if err != nil {
		noteResolverOnce("dumpsys connectivity failed: " + err.Error())
		return nil, 0
	}
	rootResolveBlocks, rootDefaultNetId = parseDumpsysConnectivity(dump)
	return rootResolveBlocks, rootDefaultNetId
}

func findRootBlock(name string) (apnNetBlock, bool) {
	blocks, defaultNetId := refreshRootBlocks()
	if name == "default" && defaultNetId > 0 {
		for _, blk := range blocks {
			if blk.netId == defaultNetId {
				return blk, true
			}
		}
	}
	name = strings.ToLower(name)
	token, isCapability := apnDumpToken[name]
	for _, blk := range blocks {
		if strings.EqualFold(blk.extra, name) {
			return blk, true
		}
		if isCapability && blockHasCapability(blk, token) {
			return blk, true
		}
	}
	return apnNetBlock{}, false
}

func rootResolveHandle(name string) (int64, error) {
	if name == "" {
		return 0, nil
	}
	if blk, ok := findRootBlock(name); ok && blk.handle > 0 {
		noteResolverTable(blk.handle, name, fmt.Sprintf("netId %d", blk.netId))
		return blk.handle, nil
	}
	noteResolverOnce("network " + name + " not found in dumpsys connectivity" +
		" (PDN down, or the dump format needs a parser update)")
	return 0, nil
}

func rootResolveNetId(name string) (int32, error) {
	if name == "" {
		return 0, nil
	}
	if blk, ok := findRootBlock(name); ok && blk.netId > 0 {
		return blk.netId, nil
	}
	return 0, nil
}

func noteResolverTable(value int64, name, how string) {
	fmt.Fprintf(os.Stderr, "[android-apn] resolved %q -> %d (%s)\n", name, value, how)
}

// noteResolverOnce prints a degradation note once per process so repeated
// dial failures do not spam the log.
func noteResolverOnce(msg string) {
	rootResolverNoted.Do(func() {
		fmt.Fprintln(os.Stderr, "[android-apn] "+msg+
			"; android_network binding degrades to no-op until resolved")
	})
}
