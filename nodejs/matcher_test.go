package nodejs

import (
	"testing"

	"github.com/quay/claircore/test"
)

func TestMatcher(t *testing.T) {
	t.Parallel()
	ctx, span := tracer.Start(test.RootContext(t), t.Name())
	defer span.End()
	test.RunMatcherTests(ctx, t, "testdata/matcher", new(Matcher))
}
