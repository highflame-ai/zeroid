package personserver

import (
	"encoding/json/v2"
	"testing"
)

func TestPersonRequestKeepsEveryMember(t *testing.T) {
	var req personRequest
	body := `{"resource":"https://api.example","justification":"why","capabilities":["interaction"],"locale":"en","hints":{"a":1}}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	if req.Resource != "https://api.example" || req.Justification != "why" || len(req.Capabilities) != 1 {
		t.Fatalf("known members: %+v", req)
	}
	if len(req.Extra) != 2 || string(req.Extra["locale"]) != `"en"` || string(req.Extra["hints"]) != `{"a":1}` {
		t.Fatalf("unknown members kept as sent: %v", req.Extra)
	}

	// A member sent twice is refused, not read as whichever came last.
	if err := json.Unmarshal([]byte(`{"resource":"https://a.example","resource":"https://b.example"}`), &personRequest{}); err == nil {
		t.Fatal("a duplicate member was accepted")
	}
}
