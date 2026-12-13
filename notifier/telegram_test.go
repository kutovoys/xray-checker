package notifier

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"xray-checker/checker"
	"xray-checker/models"
)

func TestTelegramNotifierSendsOneGroupedReportToEveryChat(t *testing.T) {
	var mu sync.Mutex
	var requests []struct {
		ChatID          string `json:"chat_id"`
		Text            string `json:"text"`
		MessageThreadID *int64 `json:"message_thread_id"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bottest-token/sendMessage" {
			t.Errorf("unexpected request path: %s", r.URL.Path)
		}
		var payload struct {
			ChatID          string `json:"chat_id"`
			Text            string `json:"text"`
			MessageThreadID *int64 `json:"message_thread_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		requests = append(requests, payload)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	notifier := NewTelegramNotifier("test-token", []string{"100", " -200_42 "}, nil, true)
	notifier.apiURL = server.URL
	notifier.client = server.Client()
	notifier.NotifyStatusChanges([]checker.StatusChange{
		{Proxy: &models.ProxyConfig{Name: "down", Protocol: "vless", Server: "down.example", Port: 443, SubName: "main"}, Online: false},
		{Proxy: &models.ProxyConfig{Name: "up", Protocol: "trojan", Server: "up.example", Port: 443, SubName: "main"}, Online: true},
	})

	deadline := time.Now().Add(time.Second)
	for {
		mu.Lock()
		count := len(requests)
		mu.Unlock()
		if count == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected one grouped request to both chats, got %d", count)
		}
		time.Sleep(time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	for _, request := range requests {
		if !strings.Contains(request.Text, "Unavailable:") || !strings.Contains(request.Text, "Restored:") {
			t.Errorf("expected grouped status message, got %q", request.Text)
		}
		if !strings.Contains(request.Text, "| main") {
			t.Errorf("expected subscription name in multi-subscription message, got %q", request.Text)
		}
		if request.ChatID == "-200" && (request.MessageThreadID == nil || *request.MessageThreadID != 42) {
			t.Errorf("expected topic 42 for chat -200, got %v", request.MessageThreadID)
		}
	}
}

func TestTelegramStatusMessagesHideSingleSubscriptionName(t *testing.T) {
	changes := []checker.StatusChange{{
		Proxy:  &models.ProxyConfig{Name: "node", Protocol: "vless", Server: "example.com", Port: 443, SubName: "only-sub"},
		Online: false,
	}}
	message := telegramStatusMessages(changes, false)[0]
	if strings.Contains(message, "only-sub") {
		t.Fatalf("single subscription name must be omitted, got %q", message)
	}
}

func TestTelegramNotifierFallsBackToDirectConnection(t *testing.T) {
	notifier := NewTelegramNotifier("test-token", []string{"100"}, func() []string { return nil }, false)
	client, err := notifier.notificationClient("")
	if err != nil {
		t.Fatalf("expected direct fallback, got error: %v", err)
	}
	if client.Transport != nil {
		t.Fatal("expected the default direct transport when no proxy is online")
	}
}

func TestTelegramNotifierFallsBackToDirectAfterProxyFailure(t *testing.T) {
	var received int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	notifier := NewTelegramNotifier("test-token", []string{"100"}, func() []string {
		return []string{"socks5://127.0.0.1:1"}
	}, false)
	notifier.apiURL = server.URL
	notifier.client = server.Client()
	if err := notifier.send(telegramChat{id: "100"}, "test"); err != nil {
		t.Fatalf("expected direct fallback, got error: %v", err)
	}
	if received != 1 {
		t.Fatalf("expected request through the second proxy, got %d", received)
	}
}

func TestTelegramNotifierDeliversBatchesInOrder(t *testing.T) {
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var mu sync.Mutex
	var messages []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Text string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		mu.Lock()
		messages = append(messages, payload.Text)
		first := len(messages) == 1
		mu.Unlock()
		if first {
			close(firstStarted)
			<-releaseFirst
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	notifier := NewTelegramNotifier("test-token", []string{"100"}, nil, false)
	notifier.apiURL = server.URL
	notifier.client = server.Client()
	notifier.NotifyStatusChanges([]checker.StatusChange{{Proxy: &models.ProxyConfig{Name: "down"}, Online: false}})
	<-firstStarted
	notifier.NotifyStatusChanges([]checker.StatusChange{{Proxy: &models.ProxyConfig{Name: "restored-1"}, Online: true}})
	notifier.NotifyStatusChanges([]checker.StatusChange{{Proxy: &models.ProxyConfig{Name: "restored-2"}, Online: true}})
	close(releaseFirst)

	deadline := time.Now().Add(time.Second)
	for {
		mu.Lock()
		count := len(messages)
		mu.Unlock()
		if count == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected three ordered batches, got %d", count)
		}
		time.Sleep(time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(messages[0], "down") || !strings.Contains(messages[1], "restored-1") || !strings.Contains(messages[2], "restored-2") {
		t.Fatalf("unexpected delivered batches: %q", messages)
	}
}

func TestTelegramNotifierKeepsNewestBatchWhenQueueIsFull(t *testing.T) {
	notifier := &TelegramNotifier{messageQueue: make(chan []string, 1)}
	notifier.enqueue([]string{"older"})
	notifier.enqueue([]string{"newer"})
	if got := <-notifier.messageQueue; got[0] != "newer" {
		t.Fatalf("queued batch = %q, want newest batch", got)
	}
}

func TestTelegramStatusMessagesSplitLongReports(t *testing.T) {
	changes := make([]checker.StatusChange, 100)
	for i := range changes {
		changes[i] = checker.StatusChange{
			Proxy:  &models.ProxyConfig{Name: strings.Repeat("node", 20), Protocol: "vless", Server: "example.com", Port: 443, SubName: "main"},
			Online: false,
		}
	}
	messages := telegramStatusMessages(changes, false)
	if len(messages) < 2 {
		t.Fatalf("expected a long report to be split, got %d message", len(messages))
	}
	for _, message := range messages {
		if len(message) > telegramMessageMaxBytes {
			t.Fatalf("message exceeds %d bytes: %d", telegramMessageMaxBytes, len(message))
		}
	}

	longLineMessages := splitTelegramMessage([]string{"header", strings.Repeat("я", telegramMessageMaxBytes)})
	for _, message := range longLineMessages {
		if len(message) > telegramMessageMaxBytes {
			t.Fatalf("long line message exceeds %d bytes: %d", telegramMessageMaxBytes, len(message))
		}
	}
}

func startTestSocks5Proxy(t *testing.T, hits *atomic.Int32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			clientConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if hits != nil {
					hits.Add(1)
				}
				// Greeting: VER, NMETHODS, METHODS...
				header := make([]byte, 2)
				if _, err := io.ReadFull(c, header); err != nil {
					return
				}
				methods := make([]byte, int(header[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				// Request: VER, CMD, RSV, ATYP
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01: // IPv4
					ip := make([]byte, 4)
					if _, err := io.ReadFull(c, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				case 0x03: // Domain
					length := make([]byte, 1)
					if _, err := io.ReadFull(c, length); err != nil {
						return
					}
					domain := make([]byte, int(length[0]))
					if _, err := io.ReadFull(c, domain); err != nil {
						return
					}
					host = string(domain)
				case 0x04: // IPv6
					ip := make([]byte, 16)
					if _, err := io.ReadFull(c, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				default:
					return
				}
				portBuf := make([]byte, 2)
				if _, err := io.ReadFull(c, portBuf); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf)
				upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), 2*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer upstream.Close()
				if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, upstream); done <- struct{}{} }()
				<-done
			}(clientConn)
		}
	}()

	return "socks5://" + ln.Addr().String()
}

func TestTelegramNotifierDoesNotRetryAfterRequestSentTimeout(t *testing.T) {
	var received atomic.Int32
	release := make(chan struct{})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	defer close(release)

	proxy1 := startTestSocks5Proxy(t, nil)
	proxy2 := startTestSocks5Proxy(t, nil)

	notifier := NewTelegramNotifier("test-token", []string{"100"}, func() []string {
		return []string{proxy1, proxy2}
	}, false)
	notifier.apiURL = server.URL
	notifier.client = &http.Client{Timeout: 100 * time.Millisecond}

	err := notifier.send(telegramChat{id: "100"}, "test")
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.Contains(err.Error(), "skipping retries to avoid duplicates") {
		t.Fatalf("expected duplicate-protection error, got: %v", err)
	}
	if got := received.Load(); got != 1 {
		t.Fatalf("expected exactly 1 request to Telegram API, got %d", got)
	}
}

func TestTelegramNotifierDoesNotRetryOnHTTPStatusError(t *testing.T) {
	var received atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	proxy1 := startTestSocks5Proxy(t, nil)
	proxy2 := startTestSocks5Proxy(t, nil)

	notifier := NewTelegramNotifier("test-token", []string{"100"}, func() []string {
		return []string{proxy1, proxy2}
	}, false)
	notifier.apiURL = server.URL
	notifier.client = &http.Client{Timeout: time.Second}

	err := notifier.send(telegramChat{id: "100"}, "test")
	if err == nil {
		t.Fatal("expected HTTP 429 error, got nil")
	}
	if !strings.Contains(err.Error(), "HTTP 429") {
		t.Fatalf("expected HTTP 429 error, got: %v", err)
	}
	if got := received.Load(); got != 1 {
		t.Fatalf("expected exactly 1 request to Telegram API, got %d", got)
	}
}

func TestTelegramNotifierPrioritizesLastWorkingProxy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	var proxyHits atomic.Int32
	workingProxy := startTestSocks5Proxy(t, &proxyHits)
	deadProxy := "socks5://127.0.0.1:1"

	notifier := NewTelegramNotifier("test-token", []string{"100"}, func() []string {
		return []string{deadProxy, workingProxy}
	}, false)
	notifier.apiURL = server.URL
	notifier.client = &http.Client{Timeout: time.Second}

	if err := notifier.send(telegramChat{id: "100"}, "first"); err != nil {
		t.Fatalf("first send failed: %v", err)
	}
	reordered := notifier.prioritizeProxyURLs([]string{deadProxy, workingProxy})
	if len(reordered) != 2 || reordered[0] != workingProxy {
		t.Fatalf("expected %s to be prioritized first, got %v", workingProxy, reordered)
	}
	if err := notifier.send(telegramChat{id: "100"}, "second"); err != nil {
		t.Fatalf("second send failed: %v", err)
	}
	if got := proxyHits.Load(); got != 2 {
		t.Fatalf("expected working proxy to be used twice, got %d", got)
	}
}
