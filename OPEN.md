# Open release candidate

`rc/1.62.0`: auth-ui loads, fetches and refreshes less. Token refresh follows the server's lifetime rather than the local clock, and the notification bell refreshes on open, focus and action instead of polling.

One RC is open at a time. This file names its branch (`rc/<version>`, the version it will become, cut from master) and what it is for; feature PRs target that branch. See [branches and CI](docs/ci.md).
