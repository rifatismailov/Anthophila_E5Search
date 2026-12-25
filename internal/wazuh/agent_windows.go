package wazuh

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	stopTimeout  = 60 * time.Second
	startTimeout = 30 * time.Second
	settle       = 10 * time.Second // the agent reads its configuration after the start
)

var configError = regexp.MustCompile(`(ERROR|CRITICAL).*(config|xml|localfile|ossec\.conf)`)

func DefaultDir() string {
	base := os.Getenv("ProgramFiles(x86)")
	if base == "" {
		base = os.Getenv("ProgramFiles")
	}
	return filepath.Join(base, "ossec-agent")
}

func NewAgent(dir string) Agent { return agent{log: filepath.Join(dir, "ossec.log")} }

type agent struct{ log string }

func (a agent) Restart() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService("WazuhSvc")
	if err != nil {
		return fmt.Errorf("Wazuh agent service: %w", err)
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stop the Wazuh agent: %w", err)
	}
	if err := wait(s, svc.Stopped, stopTimeout); err != nil {
		return err
	}
	var mark int64
	if st, err := os.Stat(a.log); err == nil {
		mark = st.Size()
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("start the Wazuh agent: %w", err)
	}
	if err := wait(s, svc.Running, startTimeout); err != nil {
		return err
	}
	time.Sleep(settle)
	if st, err := s.Query(); err != nil || st.State != svc.Running {
		return errors.New("the Wazuh agent stopped after the start")
	}
	f, err := os.Open(a.log)
	if err != nil {
		return nil // no log to check, the service runs
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() < mark {
		mark = 0 // the log was rotated
	}
	if _, err := f.Seek(mark, io.SeekStart); err != nil {
		return err
	}
	tail, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil {
		return err
	}
	if line := configError.Find(tail); line != nil {
		return fmt.Errorf("the Wazuh agent rejected the configuration: %s", line)
	}
	return nil
}

func wait(s *mgr.Service, want svc.State, timeout time.Duration) error {
	for deadline := time.Now().Add(timeout); ; time.Sleep(500 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return fmt.Errorf("query the Wazuh agent: %w", err)
		}
		if st.State == want {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the Wazuh agent did not reach the wanted state in %s", timeout)
		}
	}
}
