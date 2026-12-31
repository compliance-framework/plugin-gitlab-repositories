package emulator

import (
	"testing"

	"github.com/compliance-framework/ccf-plugin-harness/kit/kittest"
)

// The emulator answers, and calls nobody.
func TestTheEmulatorMakesNoCalls(t *testing.T) { kittest.NoOutboundCalls(t, ".") }
