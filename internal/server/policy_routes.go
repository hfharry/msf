package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type policyChange struct {
	apply, undo []string
}

// Only match the unqualified rules installed by MSF. A source-specific rule or
// masked mark belonging to another application must not count as ours.
func managedPriorities(rules string) []string {
	var priorities []string
	for line := range strings.SplitSeq(rules, "\n") {
		f := strings.Fields(line)
		if len(f) != 7 || f[1] != "from" || f[2] != "all" || f[3] != "fwmark" ||
			(f[4] != "0x1" && f[4] != "1") || (f[5] != "lookup" && f[5] != "table") || f[6] != "100" {
			continue
		}
		p, ok := strings.CutSuffix(f[0], ":")
		if _, err := strconv.ParseUint(p, 10, 32); ok && err == nil {
			priorities = append(priorities, p)
		}
	}
	return priorities
}

// ip has already filtered the routes to local defaults on lo. Query all
// tables so an absent table 100 is distinct from a failed inspection.
func policyChanges(family string, enabled bool, rules, routes string) []policyChange {
	var changes []policyChange
	change := func(kind string, add bool, args ...string) {
		op, reverse := "add", "del"
		if !add {
			op, reverse = reverse, op
		}
		changes = append(changes, policyChange{
			apply: append([]string{"ip", family, kind, op}, args...),
			undo:  append([]string{"ip", family, kind, reverse}, args...),
		})
	}
	priorities := managedPriorities(rules)
	hasRule := len(priorities) > 0
	rule := []string{"fwmark", "1", "table", "100"}
	route := []string{"local", "default", "dev", "lo", "table", "100"}
	// Remove rules before their route, and restore them with their priorities.
	if enabled && hasRule {
		priorities = priorities[1:]
	}
	for _, priority := range priorities {
		change("rule", false, append(rule, "priority", priority)...)
	}
	hasRoute := false
	for line := range strings.SplitSeq(routes, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "default" || f[2] != "table" || f[3] != "100" {
			continue
		}
		hasRoute = true
		if !enabled {
			args := route
			for i := 4; i+1 < len(f); i++ {
				if f[i] == "metric" {
					args = append(args, "metric", f[i+1])
					break
				}
			}
			change("route", false, args...)
		}
	}
	if enabled && !hasRoute {
		change("route", true, route...)
	}
	if enabled && !hasRule {
		change("rule", true, rule...)
	}
	return changes
}

func planPolicyRoutes(ctx context.Context, output *bytes.Buffer, enableIPv6 bool) ([]policyChange, error) {
	var plan []policyChange
	for _, family := range []string{"-4", "-6"} {
		inspect := func(args ...string) (string, error) {
			args = append([]string{family, "-N"}, args...)
			out, err := combinedOutputWithTimeout(ctx, 3*time.Second, "ip", args...)
			if err != nil {
				appendCommandOutput(output, out)
				return "", fmt.Errorf("inspect ip %s: %w", strings.Join(args, " "), err)
			}
			return string(out), nil
		}
		rules, err := inspect("rule", "show")
		if err != nil {
			return nil, err
		}
		routes, err := inspect("route", "show", "table", "all", "type", "local", "exact", "default", "dev", "lo")
		if err != nil {
			return nil, err
		}
		plan = append(plan, policyChanges(family, family == "-4" || enableIPv6, rules, routes)...)
	}
	return plan, nil
}

// Never interrupt a mutation halfway through on client disconnect. Check
// cancellation between bounded operations, and undo completed steps in reverse.
func commitPolicyRoutes(ctx context.Context, plan []policyChange, run func(context.Context, ...string) error, commit func(context.Context) error) (err error) {
	detached := context.WithoutCancel(ctx)
	done := 0
	defer func() {
		if err == nil || done == 0 {
			return
		}
		rollback, cancel := context.WithTimeout(detached, 15*time.Second)
		defer cancel()
		for i := done - 1; i >= 0; i-- {
			if e := run(rollback, plan[i].undo...); e != nil {
				err = errors.Join(err, fmt.Errorf("rollback policy routing: %w", e))
			}
		}
	}()
	for _, step := range plan {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := run(detached, step.apply...); err != nil {
			return err
		}
		done++
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return commit(detached)
}
