package main

import (
	"context"
	"errors"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/dynamic"
)

// errDeleted ends a wait whose object was deleted meanwhile.
var errDeleted = errors.New("deleted while waiting")

// waitFor reads the issuer, then watches it from that read, until done reports true, ctx ends or the issuer is
// deleted. It returns the last state seen, so a timeout can say what status showed. A watch that ends early, or
// whose starting point has expired, is restarted from a fresh read.
func waitFor(ctx context.Context, ri dynamic.ResourceInterface, name string,
	done func(*unstructured.Unstructured) bool) (*unstructured.Unstructured, error) {
	last, err := ri.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	selector := fields.OneTermEqualSelector("metadata.name", name).String()
	for {
		if done(last) {
			return last, nil
		}
		w, err := ri.Watch(ctx, metav1.ListOptions{FieldSelector: selector, ResourceVersion: last.GetResourceVersion()})
		switch {
		case err == nil:
			got, finished, ferr := follow(ctx, w, done)
			w.Stop()
			if got != nil {
				last = got
			}
			if finished || ferr != nil {
				return last, ferr
			}
		case ctx.Err() != nil:
			return last, ctx.Err()
		case !expired(err):
			return last, err
		}
		// The watch ended without an answer: pause briefly, read again, and watch from there.
		select {
		case <-ctx.Done():
			return last, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		fresh, err := ri.Get(ctx, name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			return last, errDeleted
		case err != nil:
			if ctx.Err() != nil {
				return last, ctx.Err()
			}
			return last, err
		}
		last = fresh
	}
}

// follow reads one watch. It reports the last object seen, and finished when done held or the issuer was deleted;
// it returns finished false, with no error, when the watch ended or reported an error event, so the caller restarts.
func follow(ctx context.Context, w watch.Interface, done func(*unstructured.Unstructured) bool) (*unstructured.Unstructured, bool, error) {
	var last *unstructured.Unstructured
	for {
		select {
		case <-ctx.Done():
			return last, true, ctx.Err()
		case ev, ok := <-w.ResultChan():
			if !ok {
				return last, false, nil
			}
			switch ev.Type {
			case watch.Deleted:
				return last, true, errDeleted
			case watch.Error:
				return last, false, nil
			case watch.Added, watch.Modified:
				u, ok := ev.Object.(*unstructured.Unstructured)
				if !ok {
					continue
				}
				last = u
				if done(u) {
					return last, true, nil
				}
			}
		}
	}
}

// expired reports whether a watch couldn't start because its starting point is too old (HTTP 410), which a fresh
// read fixes.
func expired(err error) bool {
	return apierrors.IsResourceExpired(err) || apierrors.IsGone(err)
}

// observedAtLeast is done once the controller has reported on generation gen or later.
func observedAtLeast(gen int64) func(*unstructured.Unstructured) bool {
	return func(u *unstructured.Unstructured) bool {
		return observedGeneration(u) >= gen
	}
}
