package daemon

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/config"
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/evidence"
	"github.com/rifatismailov/Anthophila_E5Search/internal/intake"
	"github.com/rifatismailov/Anthophila_E5Search/internal/intake/docscan"
	"github.com/rifatismailov/Anthophila_E5Search/internal/ipc"
	"github.com/rifatismailov/Anthophila_E5Search/internal/model"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
	"github.com/rifatismailov/Anthophila_E5Search/internal/safefs"
	"github.com/rifatismailov/Anthophila_E5Search/internal/worker"
)

func Run(ctx context.Context, c config.Config) error {
	if l, err := openLog(filepath.Join(c.DataDir, "logs", "service.log")); err == nil {
		log.SetOutput(l)
	} else {
		log.Printf("service log unavailable: %v", err)
	}
	err := run(ctx, c)
	if err != nil {
		log.Printf("E5Search stopped: %v", err)
	}
	return err
}

func run(parent context.Context, c config.Config) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	protector, err := queue.NewOSProtector()
	if err != nil {
		return err
	}
	queuePath := filepath.Join(c.DataDir, "queue.json")
	store, err := queue.Open(queuePath, protector)
	if err != nil {
		return err
	}
	if err := store.RecoverProcessing(); err != nil {
		return err
	}
	engine, err := model.Start(ctx, c.ModelDir, c.Catalog, c.Calibration, c.CatalogMode, c.Threshold)
	if err != nil {
		return err
	}
	// One compact JSON line per document, read by the Wazuh agent.
	results := result.NewStore(c.ResultsPath())
	service := &intake.Service{
		Queue:     store,
		Results:   results,
		Rejects:   intake.NewRejectStore(filepath.Join(c.DataDir, "rejected"), protector),
		MaxQueued: c.MaxQueued,
		Now:       time.Now,
		Logf:      log.Printf,
	}
	processor := &worker.Processor{
		Queue:    store,
		Analyzer: engine,
		Results:  results,
		Evidence: evidence.NewStore(filepath.Join(c.DataDir, "evidence"), protector),
	}
	var background sync.WaitGroup
	background.Go(func() { _ = processor.Run(ctx) })
	log.Printf("E5Search intake and local model ready; queue=%q", queuePath)
	if dir := c.DocScanQueueDir(); dir != "" {
		files := &docscan.Intake{Dir: dir, FS: safefs.OS{}, Service: service, Clock: docscan.SystemClock{},
			Logf: log.Printf, PID: os.Getpid()}
		background.Go(func() { files.Run(ctx) })
		log.Printf("taking the DocScan queue from %q", dir)
	}
	listenErr := ipc.ListenContext(ctx, c.Pipe, func(job document.Job) (ipc.SubmitResponse, error) {
		id, err := service.Accept(job, intake.Source{Intake: intake.Pipe})
		if err != nil {
			return ipc.SubmitResponse{}, err
		}
		return ipc.SubmitResponse{Accepted: true, ID: id}, nil
	})
	cancel()
	background.Wait()
	closeErr := engine.Close()
	if listenErr != nil {
		return listenErr
	}
	return closeErr
}
