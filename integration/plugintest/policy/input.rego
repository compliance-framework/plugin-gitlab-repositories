# The least that a policy can be: it holds for everything, and its evidence has the input that the plugin gave it.
package compliance_framework.input

violation[{"id": "none"}] if {
	input.nothing_has_this == true
}

title := "The plugin's input"
