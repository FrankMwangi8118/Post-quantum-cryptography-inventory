package report

import (
	"time"

	"github.com/FrankMwangi8118/pqc-inventory/internal/model"
	"github.com/FrankMwangi8118/pqc-inventory/internal/score"
)

// Scan is everything a report needs to know about one run.
type Scan struct {
	Findings []model.Finding
	Settings []score.Setting
	Targets  []string // as given on the command line
	Problem  string   // why the scan is incomplete, if it is
	Time     time.Time
	Version  string // this program's
}
