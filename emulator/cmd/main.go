// Command emulator serves the emulator of plugin-gitlab-repositories.
package main

import (
	"github.com/compliance-framework/ccf-plugin-harness/kit"

	emulator "github.com/compliance-framework/plugin-gitlab-repositories/emulator"
)

func main() { kit.Main(emulator.Contract, emulator.Register) }
