package ring

import (
	"testing"

	"github.com/hi-donzy/aionos/internal/judge"
)

func BenchmarkSealAndVerify(b *testing.B) {
	dev, err := Generate("bench-ring")
	if err != nil {
		b.Fatal(err)
	}
	id := dev.Identity()
	brief := judge.Brief{
		PolicyVersion: judge.DefaultPolicyVersion,
		Revision:      "r1",
		Base:          "base-commit-0001",
		FilesChanged:  []string{"internal/ring/ring.go"},
		TaintLevel:    1,
		RuleID:        "rule-bench",
		SummaryDigest: "summary-digest-bench",
	}
	proof := judge.Proof{
		JudgeID:        "judge-bench",
		Revision:       "r1",
		Base:           brief.Base,
		DiffDigest:     "diff-digest-bench",
		DraftDigest:    "draft-digest-bench",
		ProposalDigest: "proposal-digest-bench",
		Brief:          brief,
		SignatureHex:   "bench-proof-signature",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		seal := dev.SignSeal(proof)
		if err := VerifySeal(id, proof, seal); err != nil {
			b.Fatal(err)
		}
	}
}
