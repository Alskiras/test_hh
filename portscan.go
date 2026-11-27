// Package portscan предоставляет ограниченное по конкурентности TCP Connect-сканирование
// с поддержкой context.Context.
package portscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// State описывает результат попытки TCP-подключения.
type State string

const (
	Open        State = "open"
	Closed      State = "closed"
	Timeout     State = "timeout"
	Unreachable State = "unreachable"
	Canceled    State = "canceled"
	Error       State = "error"
)

// Result содержит результат проверки одного адреса хоста и порта. Host хранит
// исходную цель, а IP — адрес, к которому выполнялось подключение (nil при ошибке DNS).
type Result struct {
	Host     string
	IP       net.IP
	Port     uint16
	State    State
	Duration time.Duration
	Err      error
}

// PortSet представляет набор TCP-портов, который после создания не следует изменять.
type PortSet struct {
	ports []int
	err   error
}

// Ports создаёт набор из отдельных портов. Недопустимые значения будут
// отклонены методом Scan; это позволяет объединять наборы с помощью Combine.
func Ports(ports ...int) PortSet { return PortSet{ports: append([]int(nil), ports...)} }

// Range создаёт включительный диапазон портов.
func Range(first, last int) PortSet {
	if err := validateRange(first, last); err != nil {
		return PortSet{err: err}
	}
	ports := make([]int, 0, last-first+1)
	for p := first; p <= last; p++ {
		ports = append(ports, p)
	}
	return PortSet{ports: ports}
}

func validateRange(first, last int) error {
	if first < 1 || first > 65535 || last < 1 || last > 65535 {
		return errors.New("ports must be between 1 and 65535")
	}
	if first > last {
		return errors.New("port range start exceeds end")
	}
	return nil
}

// Combine объединяет наборы портов. Повторы удаляются при подготовке сканирования.
func Combine(sets ...PortSet) PortSet {
	var out PortSet
	for _, s := range sets {
		out.ports = append(out.ports, s.ports...)
		if out.err == nil {
			out.err = s.err
		}
	}
	return out
}

// Option задаёт параметр Scanner.
type Option func(*config) error
type config struct {
	concurrency int
	timeout     time.Duration
	resolver    *net.Resolver
	dialer      *net.Dialer
}

// WithConcurrency задаёт максимальное количество одновременно выполняемых TCP-подключений.
func WithConcurrency(n int) Option {
	return func(c *config) error {
		if n < 1 {
			return errors.New("concurrency must be positive")
		}
		c.concurrency = n
		return nil
	}
}

// WithConnectTimeout задаёт таймаут для каждой попытки подключения.
func WithConnectTimeout(d time.Duration) Option {
	return func(c *config) error {
		if d <= 0 {
			return errors.New("connect timeout must be positive")
		}
		c.timeout = d
		return nil
	}
}

// WithResolver задаёт DNS-резолвер, например для настройки разрешения имён.
func WithResolver(r *net.Resolver) Option {
	return func(c *config) error {
		if r == nil {
			return errors.New("resolver must not be nil")
		}
		c.resolver = r
		return nil
	}
}

// Scanner безопасен для повторного и конкурентного использования.
type Scanner struct {
	concurrency int
	timeout     time.Duration
	resolver    *net.Resolver
	dialer      net.Dialer
}

// New создаёт сканер. По умолчанию допускается 100 одновременных попыток
// подключения, таймаут каждой попытки — одна секунда.
func New(options ...Option) (*Scanner, error) {
	c := config{concurrency: 100, timeout: time.Second, resolver: net.DefaultResolver}
	for _, option := range options {
		if option == nil {
			return nil, errors.New("nil option")
		}
		if err := option(&c); err != nil {
			return nil, err
		}
	}
	return &Scanner{concurrency: c.concurrency, timeout: c.timeout, resolver: c.resolver, dialer: net.Dialer{}}, nil
}

type target struct {
	host string
	ip   net.IP
	port uint16
}

// Scan синхронно проверяет аргументы, затем возвращает канал с результатом
// для каждой уникальной пары адреса хоста и порта. При ошибке DNS результат
// получает состояние Error и nil в поле IP. Некорректные или пустые цели,
// а также недопустимые наборы портов приводят к ошибке вызова.
// Отмена ctx останавливает отправку заданий и прерывает активные подключения.
// После завершения воркеров канал результатов закрывается; вызывающей стороне
// следует читать из него до закрытия.
func (s *Scanner) Scan(ctx context.Context, hosts []string, set PortSet) (<-chan Result, error) {
	if s == nil {
		return nil, errors.New("nil scanner")
	}
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if len(hosts) == 0 {
		return nil, errors.New("at least one host is required")
	}
	ports, err := expandPorts(set)
	if err != nil {
		return nil, err
	}
	uniqueHosts := make([]string, 0, len(hosts))
	seen := map[string]bool{}
	for _, h := range hosts {
		if strings.TrimSpace(h) == "" {
			return nil, errors.New("host must not be empty")
		}
		if strings.ContainsAny(h, " \t\r\n") {
			return nil, fmt.Errorf("invalid host %q", h)
		}
		key := strings.ToLower(strings.TrimSuffix(h, "."))
		if ip := net.ParseIP(h); ip != nil {
			key = ip.String()
		}
		if !seen[key] {
			seen[key] = true
			uniqueHosts = append(uniqueHosts, h)
		}
	}
	out := make(chan Result)
	go s.run(ctx, uniqueHosts, ports, out)
	return out, nil
}

func expandPorts(set PortSet) ([]uint16, error) {
	if set.err != nil {
		return nil, set.err
	}
	if len(set.ports) == 0 {
		return nil, errors.New("at least one port is required")
	}
	var raw []int
	raw = append(raw, set.ports...)
	seen := map[uint16]bool{}
	result := make([]uint16, 0, len(raw))
	for _, p := range raw {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d is outside 1..65535", p)
		}
		u := uint16(p)
		if !seen[u] {
			seen[u] = true
			result = append(result, u)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result, nil
}

func (s *Scanner) run(ctx context.Context, hosts []string, ports []uint16, out chan<- Result) {
	defer close(out)
	addrs := make([][]net.IP, len(hosts))
	lookupErr := make([]error, len(hosts))
	for i, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			addrs[i] = []net.IP{ip}
			continue
		}
		resolved, err := s.resolver.LookupIP(ctx, "ip", h)
		if err != nil {
			lookupErr[i] = err
			continue
		}
		seen := map[string]bool{}
		for _, ip := range resolved {
			key := ip.String()
			if !seen[key] {
				seen[key] = true
				addrs[i] = append(addrs[i], append(net.IP(nil), ip...))
			}
		}
	}
	jobs := make(chan target)
	var wg sync.WaitGroup
	for n := 0; n < s.concurrency; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				start := time.Now()
				result := Result{Host: job.host, IP: job.ip, Port: job.port}
				if job.ip == nil {
					result.Err = lookupErrFor(hosts, lookupErr, job.host)
					result.State = Error
				} else {
					dialCtx, cancel := context.WithTimeout(ctx, s.timeout)
					conn, err := s.dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(job.ip.String(), fmt.Sprint(job.port)))
					cancel()
					if conn != nil {
						_ = conn.Close()
					}
					result.Err = err
					result.State = classify(err, ctx)
				}
				result.Duration = time.Since(start)
				select {
				case out <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for i, h := range hosts {
			if lookupErr[i] != nil || len(addrs[i]) == 0 {
				for _, p := range ports {
					select {
					case jobs <- target{host: h, port: p}:
					case <-ctx.Done():
						return
					}
				}
				continue
			}
			for _, ip := range addrs[i] {
				for _, p := range ports {
					select {
					case jobs <- target{host: h, ip: ip, port: p}:
					case <-ctx.Done():
						return
					}
				}
			}
		}
	}()
	wg.Wait()
}

func lookupErrFor(hosts []string, errs []error, host string) error {
	for i, h := range hosts {
		if h == host {
			return errs[i]
		}
	}
	return errors.New("host lookup failed")
}

func classify(err error, ctx context.Context) State {
	if err == nil {
		return Open
	}
	if ctx.Err() != nil {
		return Canceled
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return Timeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return Closed
	}
	// В Windows вместо POSIX errno возвращается WSAECONNREFUSED (10061).
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == 10061 {
		return Closed
	}
	if errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EHOSTDOWN) || errors.Is(err, syscall.ENETDOWN) {
		return Unreachable
	}
	return Error
}
