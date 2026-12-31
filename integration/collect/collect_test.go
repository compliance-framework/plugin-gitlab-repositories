// Package collect has one test, which collects everything once from an emulator that is already running. harness run
// starts it, and says whether the plugin reads all that the emulator's scope has.
package collect

import (
	"os"
	"testing"

	"github.com/compliance-framework/plugin-gitlab-repositories/integration/plugintest"
)

func TestCollectEverything(t *testing.T) {
	address := os.Getenv("EMU_URL")
	if address == "" {
		t.Skip("EMU_URL is not set: harness run starts this test, see the README")
	}
	program, err := plugintest.Build(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	got := plugintest.Run(t, program, map[string]string{"base_url": address, "token": os.Getenv("EMU_KEY_PRIVATE_TOKEN"), "group": "example-group"})
	if got.Err != nil {
		t.Fatal(got.Err)
	}
	if len(got.Inputs) == 0 {
		t.Fatal("the plugin sent no evidence")
	}
}
