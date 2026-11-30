# Open release candidate

`rc/1.61.0`: imported accounts keep what their source recorded. An unknown creation time or ban start stays unknown, a merged row's past deletion or ban applies as of its time, and a deletion before creation is refused. Usernames keep the case they were typed in.

One RC is open at a time. This file names its branch (`rc/<version>`, the version it will become, cut from master) and what it is for; feature PRs target that branch. See [branches and CI](docs/ci.md).
