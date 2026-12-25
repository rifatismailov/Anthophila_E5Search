//go:build !windows

package wazuh

import "errors"

func DefaultDir() string { return "" }

func NewAgent(string) Agent { return noAgent{} }

type noAgent struct{}

func (noAgent) Restart() error { return errors.New("the Wazuh agent is configured only on Windows") }
