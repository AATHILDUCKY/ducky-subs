package ui

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestCounterPreservesTerminalScrollback(t *testing.T) {
	originalStdout := os.Stdout
	originalEnabled := enabled
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	os.Stdout = writer
	enabled = true
	t.Cleanup(func() {
		os.Stdout = originalStdout
		enabled = originalEnabled
		_ = reader.Close()
		_ = writer.Close()
	})

	counter := NewCounter("testing progress", 20)
	for i := 0; i < 20; i++ {
		counter.Inc()
		if i%4 == 0 {
			counter.Hit()
		}
	}
	counter.Done()

	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	os.Stdout = originalStdout

	output, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	text := string(output)

	if strings.Contains(text, "\r") {
		t.Fatal("counter output contains a carriage return")
	}
	if strings.Contains(text, "\033[K") {
		t.Fatal("counter output contains a terminal line-erase sequence")
	}
	if !strings.Contains(text, "0/20") || !strings.Contains(text, "20/20") {
		t.Fatalf("counter output is missing start or completion status: %q", text)
	}
}
