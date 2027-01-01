package evidence

import (
	"context"
	"testing"
)

// FindingsForTask is the read behind the agent's export_findings_sarif. The task
// condition has to hold: FindingFilter drops an empty or non-positive TaskID and
// reads every task's findings, which would let one run export another task's.
func TestFindingsForTaskStaysInsideTheTask(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()
	own, err := s.Record(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.DB.CreateTask("evidence integration other "+t.Name(), "local fixtures", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.DeleteFindingsByTask(other.ID); s.DB.DeleteTask(other.ID) })
	inOther := in
	inOther.TaskID = other.ID
	inOther.Name = "Other task finding"
	if _, err := s.Record(ctx, inOther, nil); err != nil {
		t.Fatal(err)
	}

	fs, err := s.FindingsForTask(in.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 1 {
		t.Fatalf("the task returned %d findings, want its own one: %v", len(fs), fs)
	}
	if fs[0].ID != own.FindingID || fs[0].TaskID == nil || *fs[0].TaskID != in.TaskID {
		t.Fatalf("returned finding %+v, want id %d of task %d", fs[0], own.FindingID, in.TaskID)
	}

	for _, id := range []int64{0, -1} {
		if got, err := s.FindingsForTask(id); err == nil {
			t.Errorf("FindingsForTask(%d) returned %d findings and no error, want a refusal", id, len(got))
		}
	}
}
