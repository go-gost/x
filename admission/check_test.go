package admission

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCommandCheck(t *testing.T) {
	// Use this binary as the check so the test needs no shell or utilities.
	if os.Getenv("GOST_CHECK_CHILD") == "1" {
		switch os.Args[len(os.Args)-1] {
		case "fixed argument":
			return
		case "timeout":
			time.Sleep(10 * time.Second)
			return
		default:
			os.Exit(1)
		}
	}
	t.Setenv("GOST_CHECK_CHILD", "1")
	args := []string{"-test.run=^TestCommandCheck$", "--", "fixed argument"}
	check := CommandCheck(5*time.Second, os.Args[0], args...)
	args[2] = "failure"
	require.NoError(t, check(t.Context()))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, check(ctx), context.Canceled)
	require.Error(t, CommandCheck(5*time.Second, os.Args[0], args...)(t.Context()))
	args[2] = "timeout"
	start := time.Now()
	require.Error(t, CommandCheck(50*time.Millisecond, os.Args[0], args...)(t.Context()))
	require.Less(t, time.Since(start), 3*time.Second)
}

func TestAdmissionCheckAndMatchers(t *testing.T) {
	for _, tc := range []struct {
		name      string
		whitelist bool
		matchers  []string
		inside    bool
		outside   bool
	}{
		{"check only", false, nil, true, true},
		{"check only with whitelist", true, nil, true, true},
		{"whitelist", true, []string{"192.0.2.0/24"}, true, false},
		{"blacklist", false, []string{"192.0.2.0/24"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				attempt := 0
				check := func(context.Context) error {
					attempt++
					if attempt == 2 {
						return errors.New("offline")
					}
					return nil
				}
				a := NewAdmission(
					WhitelistOption(tc.whitelist), MatchersOption(tc.matchers),
					ReloadPeriodOption(time.Minute), CheckOption(check),
				)
				defer a.(io.Closer).Close()
				verify := func(inside, outside bool) {
					t.Helper()
					synctest.Wait()
					require.Equal(t, inside, a.Admit(t.Context(), "tcp", "192.0.2.1:80"))
					require.Equal(t, outside, a.Admit(t.Context(), "tcp", "198.51.100.1:80"))
				}
				verify(tc.inside, tc.outside)
				time.Sleep(time.Minute)
				verify(false, false)
				time.Sleep(time.Minute)
				verify(tc.inside, tc.outside)
			})
		})
	}
}

func TestAdmissionCheckExpiresWhilePolling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ready := make(chan struct{})
		a := NewAdmission(ReloadPeriodOption(time.Minute), CheckOption(func(ctx context.Context) error {
			select {
			case <-ready:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}))
		defer a.(io.Closer).Close()
		synctest.Wait()
		require.False(t, a.Admit(t.Context(), "tcp", ""))
		ready <- struct{}{}
		synctest.Wait()
		require.True(t, a.Admit(t.Context(), "tcp", ""))
		time.Sleep(time.Minute)
		synctest.Wait()
		require.False(t, a.Admit(t.Context(), "tcp", ""))
	})
}

func TestAdmissionCheckSkipsMissedTicks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan time.Time, 10)
		release := make(chan struct{})
		a := NewAdmission(ReloadPeriodOption(time.Millisecond), CheckOption(func(ctx context.Context) error {
			started <- time.Now()
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}))
		defer a.(io.Closer).Close()
		first := <-started
		// Connection traffic neither starts checks nor performs command I/O.
		for range 100 {
			require.False(t, a.Admit(t.Context(), "tcp", "127.0.0.1"))
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		require.Empty(t, started)
		release <- struct{}{}
		synctest.Wait()
		require.Empty(t, started)
		require.True(t, a.Admit(t.Context(), "tcp", "127.0.0.1"))
		time.Sleep(999 * time.Millisecond)
		synctest.Wait()
		require.Empty(t, started)
		time.Sleep(time.Millisecond)
		second := <-started
		require.Equal(t, 4*time.Second, second.Sub(first))
		require.False(t, a.Admit(t.Context(), "tcp", "127.0.0.1"))
	})
}

func TestAdmissionCheckCloseIdempotent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		stopped := make(chan struct{})
		a := NewAdmission(ReloadPeriodOption(time.Second), CheckOption(func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			close(stopped)
			// A misbehaving implementation may return nil after cancellation;
			// Close must still leave the rule denied.
			return nil
		}))
		<-started
		c := a.(io.Closer)
		done := make(chan struct{}, 2)
		go func() { c.Close(); done <- struct{}{} }()
		go func() { c.Close(); done <- struct{}{} }()
		<-done
		<-done
		<-stopped
		require.False(t, a.Admit(t.Context(), "tcp", "127.0.0.1"))
	})
}
