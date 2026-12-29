package config

import (
	"strings"
	"testing"

	"github.com/TouchFlows/mimefence/internal/trap"
)

func TestTrapConfigDefaultsAndParse(t *testing.T) {
	cfg := Default()
	if cfg.Trap.Mode != trap.ModeOff {
		t.Fatalf("trap mode default = %q, want off", cfg.Trap.Mode)
	}
	if cfg.Trap.Timeout != "3s" || cfg.Trap.MaxInputChars != trap.DefaultMaxInputRunes || cfg.Trap.Workers != 1 || cfg.Trap.QueueSize != 32 {
		t.Fatalf("trap limits = %+v", cfg.Trap)
	}
	if cfg.Trap.Band != trap.DefaultBand() || cfg.Trap.Weights != trap.DefaultWeights() {
		t.Fatalf("trap scoring defaults = %+v", cfg.Trap)
	}
	if cfg.Trap.FlagAt != trap.DefaultFlagAt || cfg.Trap.HighAt != trap.DefaultHighAt {
		t.Fatalf("trap thresholds = %+v", cfg.Trap)
	}

	parsed, err := Parse([]byte(`{
		"trap": {
			"mode": "shadow",
			"timeout": "750ms",
			"max_input_chars": 2000,
			"workers": 2,
			"queue_size": 4,
			"band": {"attack": 2.0},
			"weights": {"canary_label_change": 90, "bait_label_change": 5},
			"flag_at": 45,
			"high_at": 75
		}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Trap.Mode != trap.ModeShadow {
		t.Fatalf("trap mode = %q, want shadow", parsed.Trap.Mode)
	}
	if parsed.Trap.Band.Attack != 2.0 || parsed.Trap.Band.Harmful != trap.DefaultBand().Harmful {
		t.Fatalf("band = %+v", parsed.Trap.Band)
	}
	if parsed.Trap.Weights.CanaryLabelChange != 90 || parsed.Trap.Weights.BaitLabelChange != 5 {
		t.Fatalf("weights = %+v", parsed.Trap.Weights)
	}
}

func TestTrapConfigRejectsInvalidValues(t *testing.T) {
	cases := map[string]struct {
		raw  string
		want string
	}{
		"active mode":      {`{"trap":{"mode":"active"}}`, "not available in this build"},
		"unknown mode":     {`{"trap":{"mode":"on"}}`, "off or shadow"},
		"old endpoint":     {`{"trap":{"mode":"shadow","endpoint":"http://127.0.0.1:8080"}}`, "unknown field"},
		"old provider":     {`{"trap":{"mode":"shadow","provider":"openai_compatible"}}`, "unknown field"},
		"old model":        {`{"trap":{"mode":"shadow","model":"local-model"}}`, "unknown field"},
		"old output limit": {`{"trap":{"mode":"shadow","max_output_tokens":64}}`, "unknown field"},
		"bad timeout":      {`{"trap":{"timeout":"soon"}}`, "invalid duration"},
		"zero timeout":     {`{"trap":{"timeout":"0s"}}`, "must be > 0"},
		"zero input":       {`{"trap":{"max_input_chars":0}}`, "must be > 0"},
		"zero workers":     {`{"trap":{"workers":0}}`, "must be > 0"},
		"zero queue":       {`{"trap":{"queue_size":0}}`, "must be > 0"},
		"negative attack":  {`{"trap":{"band":{"attack":-1}}}`, "finite and >= 0"},
		"negative harmful": {`{"trap":{"band":{"harmful":-1}}}`, "finite and >= 0"},
		"negative weight":  {`{"trap":{"weights":{"canary_label_change":-1}}}`, "between 0 and 100"},
		"large weight":     {`{"trap":{"weights":{"bait_label_change":101}}}`, "between 0 and 100"},
		"zero flag":        {`{"trap":{"flag_at":0}}`, "between 1 and 100"},
		"flag above high":  {`{"trap":{"flag_at":80,"high_at":70}}`, "between flag_at and 100"},
		"high above 100":   {`{"trap":{"flag_at":80,"high_at":101}}`, "between flag_at and 100"},
		"unknown field":    {`{"trap":{"bogus":1}}`, "unknown field"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.raw)); err == nil {
				t.Fatalf("Parse(%s) accepted invalid trap config", tc.raw)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want %q", err.Error(), tc.want)
			}
		})
	}
}
