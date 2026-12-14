package proxy

// Measurement records for evaluating a migration:
//
//   - the usage ledger: every usage report the proxy receives from a UPF and
//     every one it sends to the SMF (Session Report, Modification and
//     Deletion Responses), with totals per session and URR. Comparing the two
//     shows whether the proxy loses or double-counts usage; comparing them with
//     the traffic actually sent shows whether charging survived the move.
//   - N4 latency: how long each Establishment, Modification and Deletion took
//     as the SMF sees it, and per UPF, tagged with the migration phase, so the
//     cost of dual-write on signalling can be measured.
//
// Both are kept in memory (bounded) and served by the status API. Callers hold p.mu.

import (
	"sort"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

const (
	maxUsageEntries = 200000
	maxN4Entries    = 200000
)

// Vol is a sum of usage reports.
type Vol struct {
	Total   uint64 `json:"total_bytes"`
	UL      uint64 `json:"ul_bytes"`
	DL      uint64 `json:"dl_bytes"`
	Reports int    `json:"reports"`
}

func (v *Vol) add(f *ie.VolumeMeasurementFields) {
	v.Reports++
	if f == nil {
		return
	}
	v.Total += f.TotalVolume
	v.UL += f.UplinkVolume
	v.DL += f.DownlinkVolume
}

// UsageTotals is what one URR of one session has reported: to the SMF, and
// from each UPF (whether the proxy forwarded, carried over or absorbed it).
type UsageTotals struct {
	ToSMF   Vol            `json:"to_smf"`
	FromUPF map[string]Vol `json:"from_upf"`
}

// UsageEntry is one usage report seen by the proxy.
type UsageEntry struct {
	Time    time.Time      `json:"time"`
	Session string         `json:"session"`
	Dir     string         `json:"dir"` // "upf": received from a UPF; "smf": sent to the SMF
	UPF     string         `json:"upf,omitempty"`
	Leg     LegState       `json:"leg,omitempty"`
	Msg     string         `json:"msg"` // report, modification, deletion
	URR     uint32         `json:"urr"`
	SEQN    uint32         `json:"ur_seqn"`
	Start   *time.Time     `json:"start,omitempty"`
	End     *time.Time     `json:"end,omitempty"`
	Total   uint64         `json:"total_bytes"`
	UL      uint64         `json:"ul_bytes"`
	DL      uint64         `json:"dl_bytes"`
	Phase   MigrationPhase `json:"phase,omitempty"`
}

// N4Entry is one session-level request from the SMF and how long it took.
type N4Entry struct {
	Time    time.Time          `json:"time"` // when the request arrived
	Session string             `json:"session"`
	Type    string             `json:"type"` // establishment, modification, deletion
	Phase   MigrationPhase     `json:"phase,omitempty"`
	Queued  bool               `json:"queued,omitempty"` // held while the session was being replayed
	TotalMS float64            `json:"total_ms"`         // arrival -> answer sent to the SMF
	UPFMS   map[string]float64 `json:"upf_ms"`           // per UPF: request sent -> response received
	Cause   uint8              `json:"cause"`
}

type metrics struct {
	usage  []UsageEntry
	totals map[string]map[uint32]*UsageTotals
	n4     []N4Entry
}

func (p *Proxy) phase() MigrationPhase {
	if p.mig.active() {
		return p.mig.phase
	}
	return ""
}

func msgName(t uint16) string {
	switch t {
	case ie.UsageReportWithinSessionReportRequest:
		return "report"
	case ie.UsageReportWithinSessionModificationResponse:
		return "modification"
	case ie.UsageReportWithinSessionDeletionResponse:
		return "deletion"
	}
	return "?"
}

// recordUsage notes every usage report of type t in ies. dir is "upf" (from
// the UPF named upf, on a leg in state leg) or "smf" (sent to the SMF).
func (p *Proxy) recordUsage(s *session, dir, upf string, leg LegState, ies []*ie.IE, t uint16) {
	if s == nil {
		return
	}
	now := time.Now()
	sid := hex(s.proxySEID)
	for _, ur := range findAll(ies, t) {
		kids := children(ur)
		id, _ := idOf(kids, ie.URRID)
		e := UsageEntry{Time: now, Session: sid, Dir: dir, UPF: upf, Leg: leg, Msg: msgName(t), URR: id, Phase: p.phase()}
		if x := findIE(kids, ie.URSEQN); x != nil {
			e.SEQN, _ = x.URSEQN()
		}
		if x := findIE(kids, ie.StartTime); x != nil {
			if v, err := x.StartTime(); err == nil {
				e.Start = &v
			}
		}
		if x := findIE(kids, ie.EndTime); x != nil {
			if v, err := x.EndTime(); err == nil {
				e.End = &v
			}
		}
		vm, _ := measurements(kids)
		if vm != nil {
			e.Total, e.UL, e.DL = vm.TotalVolume, vm.UplinkVolume, vm.DownlinkVolume
		}
		if len(p.metrics.usage) >= maxUsageEntries {
			p.metrics.usage = p.metrics.usage[maxUsageEntries/10:]
		}
		p.metrics.usage = append(p.metrics.usage, e)

		if p.metrics.totals == nil {
			p.metrics.totals = map[string]map[uint32]*UsageTotals{}
		}
		bySess := p.metrics.totals[sid]
		if bySess == nil {
			bySess = map[uint32]*UsageTotals{}
			p.metrics.totals[sid] = bySess
		}
		tot := bySess[id]
		if tot == nil {
			tot = &UsageTotals{FromUPF: map[string]Vol{}}
			bySess[id] = tot
		}
		if dir == "smf" {
			tot.ToSMF.add(vm)
		} else {
			v := tot.FromUPF[upf]
			v.add(vm)
			tot.FromUPF[upf] = v
		}
	}
}

func n4Type(respType uint8) string {
	switch respType {
	case message.MsgTypeSessionEstablishmentResponse:
		return "establishment"
	case message.MsgTypeSessionModificationResponse:
		return "modification"
	case message.MsgTypeSessionDeletionResponse:
		return "deletion"
	}
	return "?"
}

func (p *Proxy) recordN4(s *session, respType uint8, arrived time.Time, queued bool, phase MigrationPhase,
	upfMS map[string]float64, cause uint8) {
	e := N4Entry{Time: arrived, Type: n4Type(respType), Phase: phase, Queued: queued,
		TotalMS: float64(time.Since(arrived).Microseconds()) / 1000, UPFMS: upfMS, Cause: cause}
	if s != nil {
		e.Session = hex(s.proxySEID)
	}
	if len(p.metrics.n4) >= maxN4Entries {
		p.metrics.n4 = p.metrics.n4[maxN4Entries/10:]
	}
	p.metrics.n4 = append(p.metrics.n4, e)
}

// UsageTotals returns the totals per session (proxy SEID) and URR.
func (p *Proxy) UsageTotals() map[string]map[uint32]UsageTotals {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]map[uint32]UsageTotals{}
	for sid, m := range p.metrics.totals {
		o := map[uint32]UsageTotals{}
		for id, t := range m {
			c := UsageTotals{ToSMF: t.ToSMF, FromUPF: map[string]Vol{}}
			for k, v := range t.FromUPF {
				c.FromUPF[k] = v
			}
			o[id] = c
		}
		out[sid] = o
	}
	return out
}

// UsageLog returns the usage reports seen since the given time, optionally for one session.
func (p *Proxy) UsageLog(since time.Time, session string) []UsageEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []UsageEntry
	for _, e := range p.metrics.usage {
		if e.Time.Before(since) || (session != "" && e.Session != session) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// N4Log returns the N4 latency records since the given time.
func (p *Proxy) N4Log(since time.Time) []N4Entry {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []N4Entry
	for _, e := range p.metrics.n4 {
		if !e.Time.Before(since) {
			out = append(out, e)
		}
	}
	return out
}

// N4Stats summarizes N4 latency per message type and migration phase.
type N4Stats struct {
	Type   string         `json:"type"`
	Phase  MigrationPhase `json:"phase"`
	Count  int            `json:"count"`
	Queued int            `json:"queued"`
	P50MS  float64        `json:"p50_ms"`
	P95MS  float64        `json:"p95_ms"`
	P99MS  float64        `json:"p99_ms"`
	MaxMS  float64        `json:"max_ms"`
}

func pct(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(q*float64(len(sorted)-1) + 0.5)
	return sorted[i]
}

func (p *Proxy) N4Summary(since time.Time) []N4Stats {
	entries := p.N4Log(since)
	groups := map[[2]string][]N4Entry{}
	for _, e := range entries {
		k := [2]string{e.Type, string(e.Phase)}
		groups[k] = append(groups[k], e)
	}
	var out []N4Stats
	for k, es := range groups {
		v := make([]float64, len(es))
		st := N4Stats{Type: k[0], Phase: MigrationPhase(k[1]), Count: len(es)}
		for i, e := range es {
			v[i] = e.TotalMS
			if e.Queued {
				st.Queued++
			}
		}
		sort.Float64s(v)
		st.P50MS, st.P95MS, st.P99MS, st.MaxMS = pct(v, .5), pct(v, .95), pct(v, .99), v[len(v)-1]
		out = append(out, st)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Type != out[b].Type {
			return out[a].Type < out[b].Type
		}
		return out[a].Phase < out[b].Phase
	})
	return out
}
