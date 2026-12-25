// Package wazuh adds the results file to the configuration of the local Wazuh
// agent.
package wazuh

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Agent is the Wazuh agent service.
type Agent interface {
	// Restart returns an error when the agent does not run with the new
	// configuration.
	Restart() error
}

var (
	comment  = regexp.MustCompile(`(?s)<!--.*?-->`)
	location = regexp.MustCompile(`(?s)<location>\s*(.*?)\s*</location>`)
)

const closing = "</ossec_config>"

// AddLocalfile returns the configuration with a json <localfile> for path. The
// file may hold several <ossec_config> blocks, so it is not one XML document
// and is edited as text. changed is false when the path is already there.
func AddLocalfile(conf, path string) (out string, changed bool, err error) {
	// Comments are blanked, not removed, so that offsets stay the same.
	active := comment.ReplaceAllStringFunc(conf, func(s string) string { return strings.Repeat(" ", len(s)) })
	for _, m := range location.FindAllStringSubmatch(active, -1) {
		if strings.EqualFold(m[1], path) {
			return conf, false, nil
		}
	}
	at := strings.LastIndex(active, closing)
	if at < 0 {
		return "", false, errors.New("ossec.conf has no " + closing)
	}
	if strings.ContainsAny(path, "<>&") {
		return "", false, errors.New("the results path cannot be written to ossec.conf")
	}
	nl := "\n"
	if strings.Contains(conf, "\r\n") {
		nl = "\r\n"
	}
	block := strings.Join([]string{
		"  <!-- E5Search: added by E5Search.exe configure -->",
		"  <localfile>",
		"    <log_format>json</log_format>",
		"    <location>" + path + "</location>",
		"  </localfile>", ""}, nl)
	if at > 0 && conf[at-1] != '\n' {
		block = nl + block
	}
	return conf[:at] + block + conf[at:], true, nil
}

// Configure adds the results file to ossec.conf in dir and restarts the agent.
// When the agent does not accept it, the previous ossec.conf is put back.
func Configure(dir, results string, agent Agent) (changed bool, err error) {
	path := filepath.Join(dir, "ossec.conf")
	old, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	conf, changed, err := AddLocalfile(string(old), results)
	if err != nil || !changed {
		return false, err
	}
	// The agent logs an error for a file that does not exist yet.
	if err := os.MkdirAll(filepath.Dir(results), 0o700); err != nil {
		return false, err
	}
	f, err := os.OpenFile(results, os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return false, err
	}
	f.Close()
	// Next to the original: that folder is closed to users, and ossec.conf may
	// hold secrets.
	if err := os.WriteFile(path+".e5search.bak", old, 0o600); err != nil {
		return false, fmt.Errorf("back up ossec.conf: %w", err)
	}
	// Written in place, which keeps the permissions of the file.
	err = os.WriteFile(path, []byte(conf), 0o600)
	if err == nil {
		err = agent.Restart()
	}
	if err == nil {
		return true, nil
	}
	if restoreErr := os.WriteFile(path, old, 0o600); restoreErr != nil {
		return false, fmt.Errorf("%w; ossec.conf was NOT restored (%v), the copy is %s", err, restoreErr, path+".e5search.bak")
	}
	if restartErr := agent.Restart(); restartErr != nil {
		return false, fmt.Errorf("%w; the previous ossec.conf is restored, but the agent did not restart: %v", err, restartErr)
	}
	return false, fmt.Errorf("%w; the previous ossec.conf is restored", err)
}
