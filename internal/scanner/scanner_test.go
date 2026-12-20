package scanner

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
)

type fake struct {
	name string
	scan func(context.Context, model.Target) ([]model.Finding, error)
}

func (f fake) Name() string { return f.name }
func (f fake) Scan(ctx context.Context, t model.Target) ([]model.Finding, error) {
	return f.scan(ctx, t)
}

func found(_ context.Context, t model.Target) ([]model.Finding, error) {
	return []model.Finding{{Location: model.Location{Asset: t.Value}}}, nil
}

func targets(values ...string) []model.Target {
	var ts []model.Target
	for _, v := range values {
		ts = append(ts, model.Target{Value: v})
	}
	return ts
}

func TestRunKeepsFindingsWhenOneTargetFails(t *testing.T) {
	boom := errors.New("boom")
	flaky := fake{"flaky", func(ctx context.Context, tg model.Target) ([]model.Finding, error) {
		if tg.Value == "bad" {
			return nil, boom
		}
		return found(ctx, tg)
	}}

	got, err := Run(t.Context(), []Job{
		{flaky, targets("z", "bad", "m"), 3},
		{fake{"ok", found}, targets("a"), 0},
	})
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "flaky bad") {
		t.Errorf("error should wrap the cause and name the scanner and target, got %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3", len(got))
	}
	for i, want := range []string{"a", "m", "z"} {
		if got[i].Location.Asset != want {
			t.Errorf("finding %d is %q, want %q", i, got[i].Location.Asset, want)
		}
		if got[i].ID == "" {
			t.Errorf("finding %d has no ID", i)
		}
	}
}

func TestRunIsConcurrent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Each scanner waits for the other, so running them in turn would time out.
	a, b := make(chan struct{}), make(chan struct{})
	meet := func(mine, other chan struct{}) fake {
		return fake{"meet", func(ctx context.Context, _ model.Target) ([]model.Finding, error) {
			close(mine)
			select {
			case <-other:
				return nil, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}}
	}
	if _, err := Run(ctx, []Job{{meet(a, b), targets("x"), 1}, {meet(b, a), targets("x"), 1}}); err != nil {
		t.Fatal(err)
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	calls := 0
	s := fake{"s", func(context.Context, model.Target) ([]model.Finding, error) {
		calls++
		cancel()
		return nil, nil
	}}
	_, err := Run(ctx, []Job{{s, targets("1", "2", "3"), 1}})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if calls != 1 {
		t.Errorf("scanned %d targets after cancellation, want 1", calls)
	}
}
