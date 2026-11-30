package iam

import "time"

// UserMetricsQuery selects the UTC dates of UserMetrics, From through To, at
// most UserMetricsMaxDays of them. A zero To is today; a zero From is 29 days
// before To.
type UserMetricsQuery struct {
	From, To time.Time
}

// UserMetricsMaxDays is the most days one UserMetrics answers: the activity
// retention.
const UserMetricsMaxDays = 400

// UserMetrics is a tenant's accounts by UTC day. Counts cover accounts that
// still exist: a purged account leaves them.
type UserMetrics struct {
	Days []UserDay `json:"days"`
	// WeeklyActive and MonthlyActive count the distinct accounts active in
	// the 7 and 30 days ending on the last day.
	WeeklyActive  int64 `json:"weekly_active"`
	MonthlyActive int64 `json:"monthly_active"`
	// Stickiness is those 30 days' average daily active accounts over
	// MonthlyActive: 0 to 1, and 0 with none active.
	Stickiness float64 `json:"stickiness"`
}

// UserDay is one UTC date of UserMetrics.
type UserDay struct {
	// Date is the day, YYYY-MM-DD.
	Date string `json:"date"`
	// Registered counts the accounts created that day; ImportUsers' are
	// Imported, by the day they were imported.
	Registered int64 `json:"registered"`
	Imported   int64 `json:"imported"`
	// Active counts the accounts that made an authenticated request, signed
	// in or refreshed a session that day; SignedIn those that signed in.
	Active   int64 `json:"active"`
	SignedIn int64 `json:"signed_in"`
}
