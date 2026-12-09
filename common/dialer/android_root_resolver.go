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
// such as "mms", the pseudo name "default", or raw APN names) into netIds by
// parsing `dumpsys connectivity` on the device.
//
// This is designed for root daemons that run outside the app sandbox (e.g.
// MagicNet): such processes cannot reach ConnectivityManager, but they can
// execute dumpsys and bind by netId through the netd client.
//
// The resolver is registered automatically on Android builds; failure to
// resolve (network absent, dumpsys blocked, format change) degrades to
// "no binding" with a one-line stderr note instead of failing the dial.

const rootResolverTTL = 20 * time.Second

var (
	rootResolveMu     sync.Mutex
	rootResolveCache  = map[string]int32{}
	rootResolveExpiry time.Time
	rootResolverNoted sync.Once
)

func init() {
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
	netId int32
	caps  string
	apn   string
}

var (
	reNetId   = regexp.MustCompile(`network\{(\d+)\}`)
	reDefault = regexp.MustCompile(`(?m)^\s*Current default network:\s*(\d+)`)
	reApn     = regexp.MustCompile(`(?i)apn[=:][ \t]*"?([a-z0-9._-]+)"?`)
	reCaps    = regexp.MustCompile(`(?i)Capabilities:\s*([^\r\n]*)`)
)

// parseDumpsysConnectivity extracts cellular network blocks from the dump:
// netId, the capabilities line, and the APN name when the dump carries one.
func parseDumpsysConnectivity(dump string) []apnNetBlock {
	var blocks []apnNetBlock
	parts := strings.Split(dump, "NetworkAgentInfo{")
	for _, part := range parts[1:] {
		// keep the block bounded: NAI dumps are large, the useful fields are near
		if len(part) > 8000 {
			part = part[:8000]
		}
		m := reNetId.FindStringSubmatch(part)
		if m == nil {
			continue
		}
		netId64, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || netId64 <= 0 || netId64 > 0x7FFFFFFF {
			continue
		}
		blk := apnNetBlock{netId: int32(netId64)}
		if c := reCaps.FindStringSubmatch(part); c != nil {
			blk.caps = c[1]
		}
		if a := reApn.FindStringSubmatch(part); a != nil {
			blk.apn = strings.ToLower(a[1])
		}
		blocks = append(blocks, blk)
	}
	return blocks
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

func rootResolveNetId(name string) (int32, error) {
	if name == "" {
		return 0, nil
	}
	if n, ok := netidFromEnv(name); ok {
		return n, nil
	}
	rootResolveMu.Lock()
	defer rootResolveMu.Unlock()
	if time.Now().Before(rootResolveExpiry) {
		if n, ok := rootResolveCache[name]; ok {
			return n, nil
		}
		return 0, nil
	}
	rootResolveExpiry = time.Now().Add(rootResolverTTL)
	rootResolveCache = map[string]int32{}

	dump, err := dumpsysConnectivity()
	if err != nil {
		noteResolverOnce("dumpsys connectivity failed: " + err.Error())
		return 0, nil
	}
	blocks := parseDumpsysConnectivity(dump)

	// "default" maps to the system default network, printed as
	// "Current default network: <netId>" near the top of the dump.
	if name == "default" {
		if m := reDefault.FindStringSubmatch(dump); m != nil {
			if n, err := strconv.ParseInt(m[1], 10, 64); err == nil && n > 0 && n <= 0x7FFFFFFF {
				rootResolveCache[name] = int32(n)
			}
		}
	}

	name = strings.ToLower(name)
	token, isCapability := apnDumpToken[name]
	for _, blk := range blocks {
		caps := strings.ToUpper(blk.caps)
		if blk.apn == name {
			rootResolveCache[name] = blk.netId
			noteResolverTable(blk.netId, name, "apn match")
			break
		}
		if isCapability && strings.Contains(caps, token) && strings.Contains(caps, "CELLULAR") {
			rootResolveCache[name] = blk.netId
			noteResolverTable(blk.netId, name, "capability "+token)
			break
		}
	}
	if n, ok := rootResolveCache[name]; ok {
		return n, nil
	}
	noteResolverOnce("network " + name + " not found in dumpsys connectivity" +
		" (PDN down, or the dump format needs a parser update)")
	return 0, nil
}

func noteResolverTable(netId int32, name, how string) {
	fmt.Fprintf(os.Stderr, "[android-apn] resolved %q -> netId %d (%s)\n", name, netId, how)
}

// noteResolverOnce prints a degradation note once per process so repeated
// dial failures do not spam the log.
func noteResolverOnce(msg string) {
	rootResolverNoted.Do(func() {
		fmt.Fprintln(os.Stderr, "[android-apn] "+msg+
			"; android_network binding degrades to no-op until resolved")
	})
}
