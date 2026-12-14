package proxy

import (
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/wmnsk/go-pfcp/ie"
)

// A session like an SD-Core default bearer: 2 PDRs (UL/DL), 2 FARs, 1 QER,
// 1 URR, after the Modification that adds the gNB tunnel.
func typicalJournal(i int) *Journal {
	ue := fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255)
	j := newJournal()
	j.ApplyEstablishment([]*ie.IE{
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(255),
			ie.NewPDI(ie.NewSourceInterface(0), ie.NewFTEID(0x05, 0, nil, nil, 0), ie.NewNetworkInstance("internet"),
				ie.NewUEIPAddress(ueipV4, ue, "", 0, 0), ie.NewSDFFilter("permit out ip from any to assigned", "", "", "", 0)),
			ie.NewOuterHeaderRemoval(0, 0), ie.NewFARID(1), ie.NewQERID(1), ie.NewURRID(1)),
		ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(255),
			ie.NewPDI(ie.NewSourceInterface(1), ie.NewNetworkInstance("internet"), ie.NewUEIPAddress(ueipV4|ueipSD, ue, "", 0, 0),
				ie.NewSDFFilter("permit out ip from any to assigned", "", "", "", 0)),
			ie.NewFARID(2), ie.NewQERID(1), ie.NewURRID(1)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(0x02), ie.NewForwardingParameters(ie.NewDestinationInterface(1), ie.NewNetworkInstance("internet"))),
		ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(0x01)),
		ie.NewCreateQER(ie.NewQERID(1), ie.NewGateStatus(0, 0), ie.NewMBR(100000, 100000), ie.NewQFI(9)),
		ie.NewCreateURR(ie.NewURRID(1), ie.NewMeasurementMethod(0, 1, 1), ie.NewReportingTriggers(0x01, 0x00), ie.NewMeasurementPeriod(60*time.Second)),
		ie.NewPDNType(1), ie.NewUserPlaneInactivityTimer(300 * time.Second),
	})
	j.Learn([]*ie.IE{ie.NewCreatedPDR(ie.NewPDRID(1), ie.NewFTEID(0x01, uint32(i), net.ParseIP("10.30.17.1"), nil, 0))})
	j.ApplyModification([]*ie.IE{ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x02),
		ie.NewUpdateForwardingParameters(ie.NewDestinationInterface(0),
			ie.NewOuterHeaderCreation(0x0100, uint32(i), "10.31.0.2", "", 0, 0, 0)))})
	return j
}

func heap() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

func TestScaleJournalMemory(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	const n = 100000
	before := heap()
	keep := make([]*session, n)
	for i := range keep {
		keep[i] = &session{proxySEID: uint64(i), legs: map[string]*leg{"edge": {}}, journal: typicalJournal(i)}
	}
	after := heap()
	per := float64(after-before) / n
	ies, _ := keep[0].journal.ReplayEstablishment(newNodeID(lo), newFSEID(1, lo))
	wire, _ := marshalIEs(ies)
	t.Logf("%d sessions: %.0f MB heap, %.0f bytes/session in memory, %d bytes/session on the wire",
		n, float64(after-before)/1e6, per, len(wire))

	start := time.Now()
	for i := 0; i < n; i++ {
		ies, _ := keep[i].journal.ReplayEstablishment(newNodeID(lo), newFSEID(uint64(i), lo))
		if _, err := marshalIEs(ies); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("building + encoding %d replay messages: %s (%.1f µs each)", n, time.Since(start).Round(time.Millisecond),
		float64(time.Since(start).Microseconds())/n)
	runtime.KeepAlive(keep)
}

func BenchmarkHandleModification(b *testing.B) {
	j := typicalJournal(1)
	upd := []*ie.IE{ie.NewUpdateFAR(ie.NewFARID(2), ie.NewApplyAction(0x02),
		ie.NewUpdateForwardingParameters(ie.NewOuterHeaderCreation(0x0100, 7, "10.31.0.2", "", 0, 0, 0)))}
	r := &raw{Type: 52, HasSEID: true, SEID: 1, Seq: 1, IEs: upd}
	msg, _ := r.marshal()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		p, _ := parseRaw(msg)      // receive from the SMF
		j.ApplyModification(p.IEs) // journal
		p.SEID = 2
		if _, err := p.marshal(); err != nil { // forward to the UPF
			b.Fatal(err)
		}
	}
}
