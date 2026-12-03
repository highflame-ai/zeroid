package handler

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/internal/service"
)

func TestMoveProblemFrom(t *testing.T) {
	err := fmt.Errorf("wrapped: %w", &service.IdentityMoveError{Status: 409, Code: service.MoveCodeExternalIDTaken, Message: "taken"})
	got := moveProblemFrom(err)
	var p *moveProblem
	require.True(t, errors.As(got, &p))
	assert.Equal(t, 409, p.GetStatus())
	assert.Equal(t, "external_id_taken", p.Code)
	assert.Equal(t, "Conflict", p.Title)
	assert.Equal(t, "taken", p.Detail)

	assert.Nil(t, moveProblemFrom(errors.New("other")), "any other error is left to mapErr")
}
