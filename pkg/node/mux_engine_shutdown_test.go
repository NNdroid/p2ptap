package node

import (
	"sync"
	"testing"
)

func TestMuxDataWorkersCloseRacesWithSubmissions(t *testing.T) {
	engine := &muxEngine{}
	const submitters = 16
	const jobsPerSubmitter = 128

	var submitWG sync.WaitGroup
	submitWG.Add(submitters)
	for i := 0; i < submitters; i++ {
		go func() {
			defer submitWG.Done()
			for j := 0; j < jobsPerSubmitter; j++ {
				engine.inflightDataFrames.Add(1)
				if !engine.submitDataFrame(muxDataJob{}) {
					// The reader owns the inflight slot until the job is accepted.
					engine.inflightDataFrames.Add(-1)
				}
			}
		}()
	}

	closed := make(chan struct{})
	go func() {
		engine.CloseDataWorkers()
		close(closed)
	}()

	submitWG.Wait()
	<-closed

	if got := engine.inflightDataFrames.Load(); got != 0 {
		t.Fatalf("inflight data frames after worker shutdown = %d, want 0", got)
	}
	if engine.submitDataFrame(muxDataJob{}) {
		t.Fatal("worker pool accepted a frame after shutdown")
	}
}
