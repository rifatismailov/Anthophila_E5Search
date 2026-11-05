package daemon

import (
	"context"
	"fmt"
	"log"
	"path/filepath"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/evidence"
	"github.com/rifatismailov/Anthophila_E5Search/internal/ipc"
	"github.com/rifatismailov/Anthophila_E5Search/internal/model"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
	"github.com/rifatismailov/Anthophila_E5Search/internal/worker"
)

func Run(ctx context.Context, dataDir, pipeName, modelDir, catalog, calibration, mode string, threshold float64) error {
	protector, err := queue.NewOSProtector()
	if err != nil {
		return err
	}
	store, err := queue.Open(filepath.Join(dataDir, "queue.json"), protector)
	if err != nil {
		return err
	}
	if err := store.RecoverProcessing(); err != nil {
		return err
	}
	engine, err := model.Start(ctx, modelDir, catalog, calibration, mode, threshold)
	if err != nil {
		return err
	}
	processor := &worker.Processor{
		Queue:    store,
		Analyzer: engine,
		// One compact JSON line per document, read by the Wazuh agent.
		Results:  result.NewStore(filepath.Join(dataDir, "results", "E5Search-results.json")),
		Evidence: evidence.NewStore(filepath.Join(dataDir, "evidence"), protector),
	}
	workerDone := make(chan error, 1)
	go func() {
		workerDone <- processor.Run(ctx)
	}()
	log.Printf("E5Search intake and local model ready; queue=%q", filepath.Join(dataDir, "queue.json"))
	listenErr := ipc.ListenContext(ctx, pipeName, func(job document.Job) (ipc.SubmitResponse, error) {
		id, err := store.Enqueue(job)
		if err != nil {
			return ipc.SubmitResponse{}, fmt.Errorf("enqueue document: %w", err)
		}
		log.Printf("accepted document job id=%s", id)
		return ipc.SubmitResponse{Accepted: true, ID: id}, nil
	})
	if ctx.Err() != nil {
		<-workerDone
	}
	closeErr := engine.Close()
	if listenErr != nil {
		return listenErr
	}
	return closeErr
}
