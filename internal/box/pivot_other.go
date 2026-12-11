//go:build !linux

package box

import (
	"context"
	"io"
)

func execIsolatedContainer(_ context.Context, _ *ContainerDriver, _ Spec, _ string, _ io.Writer) error {
	return ErrUnisolatedFS
}
