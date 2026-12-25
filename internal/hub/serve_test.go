package hub

import (
	"context"
	"testing"
	"time"
)

func TestServe_StartsAndShutsDownCleanly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if err := Serve(ctx, "127.0.0.1:0", Options{DataDir: t.TempDir()}); err != nil {
		t.Fatalf("hub.Serve returned error: %v", err)
	}
}
