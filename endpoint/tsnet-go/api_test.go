package main

import (
	"bufio"
	"net"
	"testing"
)

func TestValidateTaildropName(t *testing.T) {
	for _, name := range []string{"a.txt", "report (1).pdf", ".hidden"} {
		if err := validateTaildropName(name); err != nil {
			t.Errorf("validateTaildropName(%q): %v", name, err)
		}
	}
	for _, name := range []string{"", ".", "..", "a/b.txt", "/abs", "x.partial", "x.deleted"} {
		if err := validateTaildropName(name); err == nil {
			t.Errorf("validateTaildropName(%q): want error", name)
		}
	}
}

func TestFrameConnRoundTrip(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan *frameConn, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		// Consume the header line like the Rust host does.
		buffer := make([]byte, 1)
		for {
			if _, err := conn.Read(buffer); err != nil || buffer[0] == '\n' {
				break
			}
		}
		accepted <- &frameConn{conn: conn, reader: bufio.NewReader(conn)}
	}()
	client, err := dialCallback(listener.Addr().String(), "tok")
	if err != nil {
		t.Fatal(err)
	}
	defer client.close()
	server := <-accepted
	defer server.close()
	if err := client.send(map[string]any{"type": "input", "data_b64": "aGk="}); err != nil {
		t.Fatal(err)
	}
	frame, err := server.recv()
	if err != nil {
		t.Fatal(err)
	}
	if frame["type"] != "input" || string(frameData(frame)) != "hi" {
		t.Fatalf("unexpected frame: %v", frame)
	}
	if err := server.send(map[string]any{"type": "exit", "exit_code": 3}); err != nil {
		t.Fatal(err)
	}
	frame, err = client.recv()
	if err != nil {
		t.Fatal(err)
	}
	if frameInt(frame, "exit_code") != 3 {
		t.Fatalf("unexpected exit frame: %v", frame)
	}
}
