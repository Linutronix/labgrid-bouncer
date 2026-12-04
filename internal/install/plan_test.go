// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type tracer struct{ log []string }

func (tr *tracer) step(name string, doErr, undoErr error) Step {
	return Step{
		Name: name,
		Do:   func(context.Context) error { tr.log = append(tr.log, "do "+name); return doErr },
		Undo: func(context.Context) error { tr.log = append(tr.log, "undo "+name); return undoErr },
	}
}

func TestApplyOrderAndUndo(t *testing.T) {
	tr := &tracer{}
	boom := errors.New("boom")
	steps := []Step{
		tr.step("one", nil, nil), tr.step("two", nil, nil),
		tr.step("three", boom, nil), tr.step("four", nil, nil), tr.step("five", nil, nil),
	}
	var out bytes.Buffer
	err := Apply(context.Background(), steps, false, &out)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	want := []string{"do one", "do two", "do three", "undo three", "undo two", "undo one"}
	if !reflect.DeepEqual(tr.log, want) {
		t.Errorf("log = %v, want %v", tr.log, want)
	}
}

func TestApplyUndoErrorPrintedAndContinues(t *testing.T) {
	tr := &tracer{}
	boom := errors.New("boom")
	steps := []Step{
		tr.step("one", nil, nil),
		tr.step("two", nil, errors.New("stuck")),
		{Name: "three", Do: func(context.Context) error { return boom }},
	}
	var out bytes.Buffer
	if err := Apply(context.Background(), steps, false, &out); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the first error", err)
	}
	want := []string{"do one", "do two", "undo two", "undo one"}
	if !reflect.DeepEqual(tr.log, want) {
		t.Errorf("log = %v, want %v", tr.log, want)
	}
	if !strings.Contains(out.String(), "two") || !strings.Contains(out.String(), "stuck") {
		t.Errorf("out = %q", out.String())
	}
}

func TestApplySuccessKeepsEverything(t *testing.T) {
	tr := &tracer{}
	steps := []Step{tr.step("one", nil, nil), tr.step("two", nil, nil)}
	if err := Apply(context.Background(), steps, false, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(tr.log, []string{"do one", "do two"}) {
		t.Errorf("log = %v", tr.log)
	}
}

func TestApplyDryRunChangesNothing(t *testing.T) {
	tr := &tracer{}
	steps := []Step{tr.step("make a user", nil, nil), tr.step("write a unit", nil, nil)}
	var out bytes.Buffer
	if err := Apply(context.Background(), steps, true, &out); err != nil {
		t.Fatal(err)
	}
	if len(tr.log) != 0 {
		t.Errorf("ran %v", tr.log)
	}
	if out.String() != "would: make a user\nwould: write a unit\n" {
		t.Errorf("out = %q", out.String())
	}
}

func TestApplyUndoSurvivesCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var seen error = errors.New("undo not run")
	steps := []Step{{
		Name: "one",
		Do:   func(context.Context) error { return nil },
		Undo: func(c context.Context) error { seen = c.Err(); return nil },
	}, {
		Name: "two",
		Do:   func(context.Context) error { cancel(); return context.Canceled },
	}}
	if err := Apply(ctx, steps, false, &bytes.Buffer{}); err == nil {
		t.Fatal("no error")
	}
	if seen != nil {
		t.Errorf("undo ctx err = %v", seen)
	}
}

func TestApplyKeepRestStopsOlderUndos(t *testing.T) {
	tr := &tracer{}
	boom := errors.New("boom")
	stuck := fmt.Errorf("drop-in changed: %w", ErrKeepRest)
	steps := []Step{
		tr.step("one", nil, nil), tr.step("two", nil, stuck),
		tr.step("three", boom, nil),
	}
	var out bytes.Buffer
	err := Apply(context.Background(), steps, false, &out)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	want := []string{"do one", "do two", "do three", "undo three", "undo two"}
	if !reflect.DeepEqual(tr.log, want) {
		t.Errorf("log = %v, want %v", tr.log, want)
	}
	if !strings.Contains(out.String(), "drop-in changed") {
		t.Errorf("out = %q", out.String())
	}
	if !errors.Is(err, ErrKeepRest) {
		t.Errorf("err %v does not say the rest was kept", err)
	}
}
