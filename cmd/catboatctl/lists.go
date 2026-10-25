// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/google/uuid"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Lists come a page at a time. The list commands follow next_cursor until
// they have every item, or --limit of them, and print the total that matched.

// page is one page of a list, or every page put together.
type page[T any] struct {
	Items      []T            `json:"items"`
	Total      int            `json:"total"`
	NextCursor *string        `json:"next_cursor,omitempty"`
	Counts     map[string]int `json:"counts,omitempty"`
}

// pageSize is the most a list sends at once.
const pageSize = 500

// fetchAll reads the pages of a list in turn. fetch gets one page; max > 0
// stops after that many items.
func fetchAll[T any](fetch func(cursor *string, limit int) (*http.Response, error), max int) (page[T], error) {
	var out page[T]
	var cursor *string
	for {
		limit := pageSize
		if max > 0 {
			limit = min(limit, max-len(out.Items))
		}
		p, err := decode[page[T]](fetch(cursor, limit))
		if err != nil {
			return out, err
		}
		out.Items = append(out.Items, p.Items...)
		out.Total, out.Counts = p.Total, p.Counts
		if p.NextCursor == nil || (max > 0 && len(out.Items) >= max) {
			return out, nil
		}
		cursor = p.NextCursor
	}
}

// listFlags are the flags every list command has.
type listFlags struct {
	search, sort, tag *string
	limit             *int
}

func addListFlags(fs *flag.FlagSet, sorts string) listFlags {
	return listFlags{
		search: fs.String("search", "", "only the items that match this text"),
		sort:   fs.String("sort", "", "sort by "+sorts+"; a leading - reverses"),
		limit:  fs.Int("limit", 0, "show at most this many (0: all)"),
		tag:    fs.String("tag", "", "only the items with all of these tags, comma-separated"),
	}
}

func (l listFlags) q() *string  { return opt(*l.search) }
func (l listFlags) by() *string { return opt(*l.sort) }
func (l listFlags) max() int    { return max(*l.limit, 0) }

func (l listFlags) tags() *[]string { return csv(*l.tag) }
func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// csv splits a comma-separated flag into the values of a repeated filter.
func csv(s string) *[]string {
	if s == "" {
		return nil
	}
	out := strings.Split(s, ",")
	for i := range out {
		out[i] = strings.TrimSpace(out[i])
	}
	return &out
}

// shown says how many of the matches were printed, when not all were.
func shown(n, total int) {
	if output != "json" && n < total {
		fmt.Fprintf(os.Stderr, "%d of %d shown\n", n, total)
	}
}

func listHosts(ctx context.Context, c *client.Client, p client.ListHostsParams, max int) (page[client.Host], error) {
	return fetchAll[client.Host](func(cursor *string, limit int) (*http.Response, error) {
		p.Cursor, p.Limit = cursor, &limit
		return c.ListHosts(ctx, &p)
	}, max)
}

func listNodes(ctx context.Context, c *client.Client, p client.ListNodesParams, max int) (page[client.Node], error) {
	return fetchAll[client.Node](func(cursor *string, limit int) (*http.Response, error) {
		p.Cursor, p.Limit = cursor, &limit
		return c.ListNodes(ctx, &p)
	}, max)
}

func listRoutes(ctx context.Context, c *client.Client, p client.ListRouteInstancesParams, max int) (page[client.RouteInstance], error) {
	return fetchAll[client.RouteInstance](func(cursor *string, limit int) (*http.Response, error) {
		p.Cursor, p.Limit = cursor, &limit
		return c.ListRouteInstances(ctx, &p)
	}, max)
}

func listSubscribers(ctx context.Context, c *client.Client, p client.ListSubscribersParams, max int) (page[client.Subscriber], error) {
	return fetchAll[client.Subscriber](func(cursor *string, limit int) (*http.Response, error) {
		p.Cursor, p.Limit = cursor, &limit
		return c.ListSubscribers(ctx, &p)
	}, max)
}

// routeNames looks up the names of some routes in one request.
func routeNames(ctx context.Context, c *client.Client, ids []uuid.UUID) map[uuid.UUID]string {
	out := map[uuid.UUID]string{}
	if len(ids) == 0 {
		return out
	}
	rs, _ := listRoutes(ctx, c, client.ListRouteInstancesParams{Id: &ids}, 0)
	for _, r := range rs.Items {
		out[r.Id] = r.Name
	}
	return out
}
