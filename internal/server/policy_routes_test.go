package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestPolicyRoutingPreservesExistingState(t *testing.T) {
	const other = "64: from 192.0.2.0/24 fwmark 0x1 lookup 100\n65: from all fwmark 0x1/0x1 lookup 100\n66: from all fwmark 0x1 lookup 101\n"
	const rule = "100: from all fwmark 0x1 lookup 100\n"
	const route = "2 default table 100 metric 1024 pref medium\n"
	if plan := policyChanges("-6", true, other+rule, route); len(plan) != 0 {
		t.Fatalf("unexpected churn: %v", plan)
	}
	if plan := policyChanges("-6", false, other, "2 default table 101 metric 1024"); len(plan) != 0 {
		t.Fatalf("unrelated changes: %v", plan)
	}
	plan := policyChanges("-6", true, other+rule+"101: from all fwmark 0x1 lookup 100", route)
	if len(plan) != 1 || strings.Join(plan[0].apply, " ") != "ip -6 rule del fwmark 1 table 100 priority 101" {
		t.Fatalf("duplicate rule plan: %v", plan)
	}
	plan = policyChanges("-6", false, other+rule, route)
	if len(plan) != 2 || strings.Join(plan[0].undo, " ") != "ip -6 rule add fwmark 1 table 100 priority 100" || strings.Join(plan[1].undo, " ") != "ip -6 route add local default dev lo table 100 metric 1024" {
		t.Fatalf("incomplete undo: %v", plan)
	}
}

func TestPolicyRouteRollback(t *testing.T) {
	plan := policyChanges("-4", true, "", "")
	rejected := errors.New("batch rejected")
	failed := errors.New("failed to remove rule")
	var calls []string
	run := func(ctx context.Context, args ...string) error {
		calls = append(calls, args[2]+" "+args[3])
		if args[2] == "rule" && args[3] == "del" {
			return failed
		}
		return nil
	}
	err := commitPolicyRoutes(t.Context(), plan, run, func(context.Context) error { return rejected })
	if !errors.Is(err, rejected) || !errors.Is(err, failed) || !slices.Equal(calls, []string{"route add", "rule add", "rule del", "route del"}) {
		t.Fatalf("calls=%v error=%v", calls, err)
	}
}

func TestPolicyRouteCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var calls []string
	err := commitPolicyRoutes(ctx, policyChanges("-4", true, "", ""), func(step context.Context, args ...string) error {
		if step.Err() != nil {
			t.Fatal("rollback inherited cancellation")
		}
		calls = append(calls, strings.Join(args, " "))
		cancel()
		return nil
	}, func(context.Context) error { t.Fatal("committed after cancellation"); return nil })
	if !errors.Is(err, context.Canceled) || !slices.Equal(calls, []string{"ip -4 route add local default dev lo table 100", "ip -4 route del local default dev lo table 100"}) {
		t.Fatalf("calls=%v error=%v", calls, err)
	}
}
