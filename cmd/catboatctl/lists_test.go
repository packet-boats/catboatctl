// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
)

// fakeList serves n items a page at a time, as the Admin API does.
func fakeList(t *testing.T, n int, calls *int) func(cursor *string, limit int) (*http.Response, error) {
	return func(cursor *string, limit int) (*http.Response, error) {
		*calls++
		start := 0
		if cursor != nil {
			start, _ = strconv.Atoi(*cursor)
		}
		if limit < 1 || limit > pageSize {
			t.Errorf("limit %d", limit)
		}
		p := page[int]{Total: n, Items: []int{}}
		for i := start; i < min(start+limit, n); i++ {
			p.Items = append(p.Items, i)
		}
		if end := start + len(p.Items); end < n {
			c := strconv.Itoa(end)
			p.NextCursor = &c
		}
		body, _ := json.Marshal(p)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	}
}

// The list commands follow next_cursor to the end, or stop at --limit.
func TestFetchAll(t *testing.T) {
	calls := 0
	all, err := fetchAll[int](fakeList(t, 1234, &calls), 0)
	if err != nil || len(all.Items) != 1234 || all.Total != 1234 || calls != 3 || all.Items[1233] != 1233 {
		t.Errorf("all: %d items, total %d, %d calls, %v", len(all.Items), all.Total, calls, err)
	}
	calls = 0
	some, err := fetchAll[int](fakeList(t, 1234, &calls), 600)
	if err != nil || len(some.Items) != 600 || some.Total != 1234 || calls != 2 {
		t.Errorf("600: %d items, total %d, %d calls, %v", len(some.Items), some.Total, calls, err)
	}
	calls = 0
	one, err := fetchAll[int](fakeList(t, 1234, &calls), 1)
	if err != nil || len(one.Items) != 1 || calls != 1 {
		t.Errorf("1: %d items, %d calls, %v", len(one.Items), calls, err)
	}
	calls = 0
	none, err := fetchAll[int](fakeList(t, 0, &calls), 0)
	if err != nil || len(none.Items) != 0 || calls != 1 {
		t.Errorf("empty: %d items, %d calls, %v", len(none.Items), calls, err)
	}
}

func TestCSV(t *testing.T) {
	if csv("") != nil {
		t.Error("an empty flag is no filter")
	}
	if got := *csv("ready, unreachable"); len(got) != 2 || got[1] != "unreachable" {
		t.Errorf("csv: %q", got)
	}
}
