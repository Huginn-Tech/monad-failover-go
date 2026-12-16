// Package rpcsync judges whether this node is in sync from its JSON-RPC
// endpoint, for hosts without monad-status.
//
// eth_syncing is not the answer: the Monad RPC returns false for it
// unconditionally, so a node still catching up looks synced. What can be
// established over RPC is that the node answers on the right chain, that
// its head is close to the heads the public Foundation RPCs report, and
// that both the local head and at least one reference advance. A node
// that cannot be reached, or a network that cannot be compared against,
// is "unverified", never "in sync".
//
// The comparison reads the references first and the local head last, so
// the time the reference calls take counts in the node's favour: a node at
// the tip reads level with or ahead of what the references showed, and a
// difference of more than a few blocks is lag, not measurement.
package rpcsync

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/s0urledd/monad-failover-go/internal/netinfo"
	"github.com/s0urledd/monad-failover-go/internal/ui"
)

// Verdict is the outcome of one check.
type Verdict int

const (
	Unverified Verdict = iota // could not compare: RPC or references unreachable, malformed
	NotInSync                 // compared, and the node is behind, stalled or on another chain
	InSync                    // compared, and the node keeps up with the network
)

// Result carries the verdict and the numbers behind it. Detail explains a
// verdict that is not InSync; an in-sync node needs only Behind.
type Result struct {
	Verdict      Verdict
	LocalRefused bool   // initial connection to the local RPC was refused
	Detail       string // one line, for the operator
	Behind       uint64 // blocks the local head trails the network head, 0 when level or ahead
}

// Config is one check.
type Config struct {
	Local      string        // this node's JSON-RPC endpoint
	References []string      // public endpoints of the same network
	ChainID    uint64        // expected eth_chainId
	Interval   time.Duration // between the two head readings
}

const (
	// DefaultMaxBehind is a couple of seconds of blocks: the local head is
	// read after the references, so a node at the tip shows 0 or 1 behind and
	// anything past this is real lag. State sync leaves thousands to catch up.
	DefaultMaxBehind = 5

	// DefaultMaxAhead: a local head this far past every public RPC means the
	// references are stale, not that the node is ahead of the network.
	DefaultMaxAhead = 50
)

// Verify runs the check: chain, two readings of every head, comparison.
func Verify(c Config) Result {
	cl := client{netinfo.Client(10 * time.Second)}

	chain, err := cl.chainID(c.Local)
	if err != nil {
		var request *url.Error
		refused := errors.As(err, &request) && request.URL == c.Local && errors.Is(err, syscall.ECONNREFUSED)
		return Result{Verdict: Unverified, LocalRefused: refused, Detail: "local RPC did not answer eth_chainId (" + errText(err) + "); the RPC answers only once state sync is done"}
	}
	if chain != c.ChainID {
		return Result{Verdict: NotInSync, Detail: fmt.Sprintf("local RPC is on chain %d, expected %d", chain, c.ChainID)}
	}
	if cl.syncing(c.Local) {
		return Result{Verdict: NotInSync, Detail: "local RPC reports eth_syncing in progress"}
	}

	first, err := cl.head(c.Local)
	if err != nil {
		return Result{Verdict: Unverified, Detail: "local RPC did not answer eth_blockNumber (" + errText(err) + ")"}
	}
	// A reference that is down or on another chain is left out. Each is then
	// compared to itself: without a second reading it cannot show progress,
	// even when another reference has a higher head.
	before := make(map[string]uint64)
	for _, u := range c.References {
		if id, err := cl.chainID(u); err != nil || id != c.ChainID {
			continue
		}
		if h, err := cl.head(u); err == nil {
			before[u] = h
		}
	}
	time.Sleep(c.Interval)
	var net uint64
	advanced := false
	for u, prev := range before {
		if h, err := cl.head(u); err == nil {
			net = max(net, h)
			advanced = advanced || h > prev
		}
	}
	// The local head last: see the package comment.
	second, err := cl.head(c.Local)
	switch {
	case err != nil:
		return Result{Verdict: Unverified, Detail: "local RPC stopped answering eth_blockNumber (" + errText(err) + ")"}
	case len(before) == 0:
		return Result{Verdict: Unverified, Detail: "no public RPC of this network could be reached to compare against (" + strings.Join(c.References, ", ") + ")"}
	case !advanced:
		return Result{Verdict: Unverified, Detail: "no public RPC advanced across both readings"}
	case second <= first:
		return Result{Verdict: NotInSync, Detail: fmt.Sprintf("local head did not advance between two readings (%d, %d); network head %d", first, second, net)}
	case second+DefaultMaxBehind < net:
		return Result{Verdict: NotInSync, Detail: fmt.Sprintf("local head %d is %d blocks behind the network head %d", second, net-second, net)}
	case second > net+DefaultMaxAhead:
		return Result{Verdict: Unverified, Detail: fmt.Sprintf("local head %d is ahead of every public RPC (%d); cannot compare", second, net)}
	}
	return Result{Verdict: InSync, Behind: max(net, second) - second,
		Detail: fmt.Sprintf("local head %d, network head %d, advancing", second, net)}
}

// errText is a request error as Detail carries it. The message of a
// JSON-RPC error, and the target of a redirect inside a transport error, are
// chosen by the other end and Detail is printed: no escape sequence and no
// endless text may pass.
func errText(err error) string { return ui.PrintableN(err.Error(), 200) }

type client struct{ http *http.Client }

// call performs one JSON-RPC request and returns the raw result.
func (c client) call(url, method string) (json.RawMessage, error) {
	resp, err := c.http.Post(url, "application/json", strings.NewReader(`{"jsonrpc":"2.0","method":"`+method+`","params":[],"id":1}`))
	if err != nil {
		return nil, err
	}
	data, err := netinfo.ReadBody(resp, 64*1024)
	if err != nil {
		return nil, err
	}
	var r struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &r) != nil {
		return nil, errors.New("not a JSON-RPC response")
	}
	if r.Error != nil {
		return nil, errors.New("RPC error: " + ui.PrintableN(r.Error.Message, 120))
	}
	if len(r.Result) == 0 {
		return nil, errors.New("empty result")
	}
	return r.Result, nil
}

func (c client) quantity(url, method string) (uint64, error) {
	raw, err := c.call(url, method)
	if err != nil {
		return 0, err
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return 0, errors.New(method + ": result is not a string")
	}
	s = strings.TrimPrefix(strings.ToLower(s), "0x")
	n, err := strconv.ParseUint(s, 16, 64)
	if err != nil || len(s) > 16 {
		return 0, errors.New(method + ": result is not a quantity")
	}
	return n, nil
}

func (c client) chainID(url string) (uint64, error) { return c.quantity(url, "eth_chainId") }
func (c client) head(url string) (uint64, error)    { return c.quantity(url, "eth_blockNumber") }

// syncing is true only for a sync object; false, an error or a malformed
// answer proves nothing and is reported as not syncing.
func (c client) syncing(url string) bool {
	raw, err := c.call(url, "eth_syncing")
	return err == nil && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{"))
}

// ChainID is the chain id of a network name, 0 when unknown.
func ChainID(network string) uint64 {
	switch network {
	case "mainnet":
		return 143
	case "testnet":
		return 10143
	}
	return 0
}
