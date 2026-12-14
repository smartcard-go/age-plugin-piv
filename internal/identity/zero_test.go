package identity_test

import (
	"testing"

	"github.com/smartcard-go/age-plugin-piv/internal/identity"
)

func TestZeroIdentityDoesNotPanic(t *testing.T) {
	t.Parallel()
	var zero identity.Identity
	if _, err := zero.AppendBinary(nil); err == nil {
		t.Error("zero Identity.AppendBinary succeeded, want error")
	}
	if got := zero.String(); got != "" {
		t.Errorf("zero Identity.String() = %q, want empty", got)
	}
}
