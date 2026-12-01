package cf

import "testing"

func TestPoolNextClientRoundRobin(t *testing.T) {
	a := &Client{}
	b := &Client{}
	c := &Client{}
	a.connected.Store(true)
	b.connected.Store(true)
	c.connected.Store(true)
	p := newPoolFromClients([]*Client{a, b, c})

	got := []*Client{
		p.nextClient(),
		p.nextClient(),
		p.nextClient(),
		p.nextClient(),
		p.nextClient(),
	}
	want := []*Client{a, b, c, a, b}

	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("selection %d = %p, want %p", i, got[i], want[i])
		}
	}
	b.connected.Store(false)
	for i := 0; i < 6; i++ {
		if got := p.nextClient(); got != a && got != c {
			t.Fatalf("选中了未连接的隧道: %p", got)
		}
	}
}
