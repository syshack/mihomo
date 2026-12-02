package cf

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

type Pool struct {
	clients []*Client
	mu      sync.Mutex
	next    int
	ctx     context.Context
	cancel  context.CancelFunc
}

func NewPool(opt Option) (*Pool, error) {
	return NewPoolContext(context.Background(), opt)
}

func NewPoolContext(ctx context.Context, opt Option) (*Pool, error) {
	first, err := newClient(ctx, opt)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = first.Close()
		return nil, err
	}
	p := newPoolFromClients([]*Client{first})
	if opt.TunnelCount > 1 {
		go p.fill(opt)
	}
	return p, nil
}

func newPoolFromClients(clients []*Client) *Pool {
	ctx, cancel := context.WithCancel(context.Background())
	return &Pool{clients: clients, ctx: ctx, cancel: cancel}
}

func (p *Pool) fill(opt Option) {
	extra := opt.TunnelCount - 1
	if extra <= 0 {
		return
	}
	if extra == 1 {
		p.fillOne(opt)
		return
	}
	// 并发拨号剩余隧道（上限 4 并发），大幅缩短多隧道冷启动时间。
	workers := extra
	if workers > 4 {
		workers = 4
	}
	jobs := make(chan struct{}, extra)
	for i := 0; i < extra; i++ {
		jobs <- struct{}{}
	}
	close(jobs)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for range jobs {
				if p.ctx.Err() != nil {
					return
				}
				p.fillOne(opt)
			}
		}()
	}
	wg.Wait()
}

func (p *Pool) fillOne(opt Option) {
	initial := opt.ReconnectInitialBackoff
	if initial <= 0 {
		initial = 500 * time.Millisecond
	}
	maxBackoff := opt.ReconnectMaxBackoff
	if maxBackoff < initial {
		maxBackoff = initial
	}
	backoff := initial
	for {
		if p.ctx.Err() != nil {
			return
		}
		client, err := newClient(p.ctx, opt)
		if err != nil {
			timer := time.NewTimer(jitterDuration(backoff))
			select {
			case <-p.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if backoff < maxBackoff {
				growth := backoff
				if growth > maxBackoff-backoff {
					growth = maxBackoff - backoff
				}
				backoff += growth
			}
			continue
		}
		p.mu.Lock()
		if p.ctx.Err() != nil {
			p.mu.Unlock()
			_ = client.Close()
			return
		}
		p.clients = append(p.clients, client)
		p.mu.Unlock()
		return
	}
}

func (p *Pool) nextClient() *Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.clients) == 0 || p.ctx.Err() != nil {
		return nil
	}
	for range p.clients {
		client := p.clients[p.next]
		p.next = (p.next + 1) % len(p.clients)
		if client.connected.Load() {
			return client
		}
	}
	// 所有隧道均处于空闲休眠或断线状态时，轮询返回一个实例由 Open* 按需唤醒。
	client := p.clients[p.next]
	p.next = (p.next + 1) % len(p.clients)
	return client
}

func (p *Pool) OpenStream(ctx context.Context, target string) (net.Conn, error) {
	c := p.nextClient()
	if c == nil {
		return nil, errors.New("no tunnel available")
	}
	return c.OpenStream(ctx, target)
}

func (p *Pool) OpenPacket(ctx context.Context, target string) (net.PacketConn, error) {
	c := p.nextClient()
	if c == nil {
		return nil, errors.New("no tunnel available")
	}
	return c.OpenPacket(ctx, target)
}

func (p *Pool) OpenPacketAny(ctx context.Context) (net.PacketConn, error) {
	c := p.nextClient()
	if c == nil {
		return nil, errors.New("no tunnel available")
	}
	return c.OpenPacketAny(ctx)
}

func (p *Pool) Close() error {
	p.mu.Lock()
	p.cancel()
	clients := p.clients
	p.clients = nil
	p.mu.Unlock()
	var first error
	for _, c := range clients {
		if err := c.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
