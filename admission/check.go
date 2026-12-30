package admission

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"time"
)

// Check reports success with nil. Checks must honor cancellation and may
// be called concurrently by different rules referencing the same name.
type Check func(context.Context) error

// CommandCheck binds the executable, arguments and timeout at registration
// time. The process runs directly and only its exit status is used.
func CommandCheck(timeout time.Duration, executable string, args ...string) Check {
	args = slices.Clone(args)
	return func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if timeout <= 0 || executable == "" {
			return errors.New("invalid admission check command or timeout")
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := exec.CommandContext(ctx, executable, args...).Run(); err != nil {
			return err
		}
		if !fresh(start, time.Now(), timeout) {
			return context.DeadlineExceeded
		}
		return ctx.Err()
	}
}

// A monotonic clock can pause during suspend. Check wall time as well so
// waking from sleep or adjusting the clock cannot extend a success.
func fresh(start, now time.Time, limit time.Duration) bool {
	elapsed := now.Sub(start)
	wall := now.Round(0).Sub(start.Round(0))
	return elapsed >= 0 && elapsed < limit && wall >= 0 && wall < limit
}
