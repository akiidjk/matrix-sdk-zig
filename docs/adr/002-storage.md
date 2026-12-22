# 2. Keep storage outside the core and offer SQLite as an option

Accepted. The core package defines what must survive a restart and when. It does not choose a database.

`SyncStore.Changes` lists everything a batch changed. The application saves it in one transaction before the next sync request, because that request makes the server delete the to-device messages of the batch. After a restart it rebuilds the store with the `restore` functions. A crash before the save resumes from the older token, and the server sends the batch again. This needs no storage interface: any database can read plain data.

The separate `matrix_sqlite` module implements this for SQLite. Applications opt in with the `sqlite` build option. Others neither download nor compile it. Bots can stay in memory, and applications with their own database can use it. End-to-end encryption state needs the same guarantees and must not be reimplemented by each application, so a maintained implementation belongs to the SDK.

The dependency is the official amalgamation, SQLite 3.55.0, in the public domain, fetched from sqlite.org and pinned by package hash. It has no transitive dependencies and needs libc. Zig 0.17.1 compiles it for Linux, macOS and Windows. The bindings are handwritten for the few functions in use. To remove SQLite, delete the `sqlite` directory and its build option. The core does not change.

The database is not encrypted. On POSIX `open` limits it and its journals to their owner and refuses a symlink. The caller supplies a private directory. The database must never hold access tokens, which belong to the caller's secret store. Decide encryption at rest before storing decrypted messages in M7.
