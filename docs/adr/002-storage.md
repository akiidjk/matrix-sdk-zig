# 2. Keep storage outside the core and offer SQLite as an option

Accepted. The core package defines what must survive a restart and when. It does not choose a database.

`SyncStore.Changes` lists everything a batch changed. The application saves it in one transaction before the next sync request, because that request makes the server delete the to-device messages of the batch. After a restart it rebuilds the store with the `restore` functions. A crash before the save resumes from the older token, and the server sends the batch again. This needs no storage interface: any database can read plain data.

The separate `matrix_sqlite` module implements this for SQLite. Applications opt in with the `sqlite` build option. Others neither download nor compile it. Bots can stay in memory, and applications with their own database can use it. End-to-end encryption state needs the same guarantees and must not be reimplemented by each application, so a maintained implementation belongs to the SDK.

The dependency is the official amalgamation, SQLite 3.55.0, in the public domain, fetched from sqlite.org and pinned by package hash. It has no transitive dependencies and needs libc. Zig 0.17.1 compiles it for Linux, macOS and Windows. The bindings are handwritten for the few functions in use. To remove SQLite, delete the `sqlite` directory and its build option. The core does not change.

The database is not encrypted. On POSIX `open` limits it and its journals to their owner and refuses a symlink. The caller supplies a private directory. The database must never hold access tokens, which belong to the caller's secret store. Decide encryption at rest before storing decrypted messages in M7.

For 1.0 the database stays unencrypted. Encrypted events are stored as ciphertext and their keys are in the crypto store, which has a passphrase. Encrypting this file needs another SQLite build and a key from the application, and can become an option later without breaking the API.

Version 6 adds the tables of `Store.BotItem`, which `matrix_bot` uses. These functions are part of the stable API of `matrix_sqlite`, also for applications without `matrix_bot`, and only the bot module is Experimental. A bot needs no queue: positions in `timeline` and `gap` already follow the order of the server, so `bot_progress` holds only the position of the last finished event, and flags mark the gaps and invites that are done. `save` and `fillGap` therefore stay the only transactions that add work, and other applications can ignore the tables. `bot_value` holds the invites settled with `Store.settleInvite`, and `save` removes them once the room has another membership. Otherwise `bot_value` and `bot_schedule` are unused so far. They reserve a namespaced JSON store and schedules for bots, with polls as values of one namespace, so that this needs no further upgrade.

A saved batch survives power loss, also on macOS, where `Store` asks SQLite for a full flush. The crypto store of `matrix-sdk-crypto` has no such option there. The next `Store.save` on the same drive flushes it too, and it always follows the received keys. After sending a message, its keys can be lost until then.
