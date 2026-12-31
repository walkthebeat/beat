# The protocol between the service and sensors

What travels on the bus and how it is signed and sealed. The normative text is in the two implementations' module
docs, kept in step by shared test vectors:

| | Python (the client and the service) | Rust (the sensor) | Vectors |
| --- | --- | --- | --- |
| Messages and blobs | `src/beat/wire.py` | `sensor/src/wire.rs` | `tests/wire_vectors.json` |
| Signatures, sealing, credentials, deny list | `src/beat/seal.py` | `sensor/src/seal.rs` | `tests/seal_vectors.json` |

The security reasoning behind it: `docs/security.md`.

## Messages

NATS subjects; nothing is kept on the bus (0.3: no JetStream). The payload is a content-addressed blob; the headers are
the relations (survey, target, times).

| Subject | Transport | Payload | From | Headers |
| --- | --- | --- | --- | --- |
| `beat.ask.all`, `beat.ask.host.<name>` | core NATS | question | member, countersigned by the collector | Beat-Survey, Beat-Question, Beat-Key, Beat-Timeout, Beat-Issued, Beat-Deadline, Beat-Cred, Beat-Targets (optional), Beat-Profile (optional), Beat-Subjects (optional) |
| `beat.ack.<survey>` | core NATS | none | sensor | Beat-Survey, Beat-Question, Beat-Target, Beat-Answer-By, Beat-Sensor |
| `beat.answer.<survey>` | request | sealed answer | sensor | Beat-Survey, Beat-Question, Beat-Target, Beat-Outcome, Beat-Started, Beat-Finished, Beat-Phases, Beat-Sensor; reply `{"stored": true}` or `{"refused": why}` |
| `beat.heartbeat.<name>` | core NATS | heartbeat | sensor | (the entry is signed JSON) |
| `beat.guide.put` | request | the builtins guide | sensor | reply `{"hash"}`: kept by it |
| `beat.deny.get` | request | none | sensor | reply: the org root's deny list as the root signed it, or empty |
| `beat.order.host.<name>` | core NATS | order | member, countersigned by the collector | Beat-Cred, Beat-Key, Beat-Targets |
| `beat.hits.<name>` | request | sealed hits | sensor | Beat-Order, Beat-Batch, Beat-Target, Beat-Sensor; reply as for an answer |

`Beat-Phases` says where an answer's time went: `key=N,...`, in milliseconds except keys ending in `_calls` (counts)
and `_bytes`. The sensor's steps: `queue` (waiting for a slot), `secrets` (finding secret files), `run` (all of what
follows), `needs` (`beat-probe needs`), `prepare` (the secrets map file, the bind list), `unit` (systemd-run, start to
end), `retry=1` (the unit again without placeholders: mounts refused), `seal`. Then beat-probe's run result `timings`
(docs/probes.md §9), flattened: `tools`, `compile`, `eval`, `mask`, `probe`, `cpu`, `cpu_children`, `read_bytes`, and
per builtin `<builtin>=N,<builtin>_calls=N`. Sensors before 0.2.2 send `queue`, `secrets` and `run` only; readers keep
keys they do not know. It is a header like the times beside it, not part of the answer: the answer's hash
names it, and equal answers must stay equal. `Beat-Started` and `Beat-Finished` are to the millisecond
(`2026-11-09T00:01:35.123Z`; before 0.2.2, to the second).

`Beat-Profile: 1` on a question (prepared by the collector when the member asks, signed by the member with the rest:
a client refuses to sign it unasked, or to sign without it when it asked): beat-probe `--profile`, each host call
timed, the slowest as records of the answer (docs/probes.md §9). An older sensor ignores it.

`Beat-Subjects` on a question: what it is about, a JSON list of objects on one line of ASCII (`wire.subjects_header`),
at most 64 KiB; with `beat ask --cluster --selector`, the pods the selector matched. Prepared by the collector from
the member's `survey.prepare`, signed by the member with the rest (a client refuses to sign subjects it did not give);
the sensor refuses a question whose subjects are not a list of objects or too large, and hands them to the probe
(`subjects()`, docs/probes.md [B11d]). Not part of the question's hash: like Beat-Targets, it says where to look, so
the same probe stays the same question when the pods change. An older sensor ignores it (its probe has no
`subjects()`, so such a question fails there as an unknown name). A heartbeat's `secret_walk` says when secret files were last walked for
and what was left out (`docs/security.md`).

- A sensor acks only when its answer is not out within a second, with the time it will answer by.
- Nothing depends on the order messages arrive in.

## Delivery

The collector that asked a survey listens on `beat.ack.<survey>` and `beat.answer.<survey>` from before its question
goes out until its deadline, when it destroys the survey's key. A collector that restarted holds none of the old keys
and listens for none of the old surveys.

A sensor sends each answer as a request and waits for the reply until the survey's deadline, which the collector
sends once the answer is stored (or refused: sealed, too late, not admitted). It does not send again because the reply
is slow: a collector that is behind replies late, and records what reached it before the deadline. It sends again:

- after "no responders" (nobody listening: the bus restarting, or the survey's collector gone), in 1 s, doubling to
  8 s;
- when its connection drops while it waits (the request or the reply may have gone with it), once it is back.

At the deadline it gives up. An answer that arrives twice is harmless: the collector writes by hash. Heartbeats, acks,
the guide and the deny list are not retried: the next heartbeat (every 10 s) sends them again.

## Standing orders

A **standing order** is a list of watchpoints that stays on a host (`docs/security.md`, "What a watchpoint can do").
What one sends when its condition comes true is a **hit**. A host holds one order.

**The order** is JSON: `{version, owner, expires, logs, files, listeners, connections, settings, watchpoints}` (`norm/src/order.rs`). It is signed as
a question is, kind `order`: by a member, and by the collector over the same bytes. `Beat-Targets` names its hosts, and
`Beat-Key` is the public key its hits are sealed to, which is the collector's.

The service publishes an order to each of its hosts. The bus keeps nothing, so a host that was away missed it. Each
heartbeat says which version the host holds, and the service publishes the order again to one that does not have it.

The sensor takes an order only when all of this holds:

- both signatures are good, and the member is not on the deny list;
- `Beat-Targets` names this host;
- `owner` is the member who signed;
- `version` is higher than the one held. A version is the time the order was issued, in unix seconds, so one more than
  5 minutes in the future is refused: no later order could replace it;
- `expires` is at most 30 days ahead, and not after the member's credential;
- it stays inside the sensor's limits.

It keeps the order in a file, so that a restart of the sensor, or of the service, does not stop the watching, and an
older order cannot come back. It checks all but the version again every 10 s: an order ends when its owner is denied, or
when its root's or collector's key leaves the host.

An order with no watchpoints ends the one before it. Ending one therefore takes a member's signature too: the service
can keep an order from a host, but cannot make one or end one.

**Hits** go in batches: `{v: 1, hits: [...], lost: N}`, sealed to the order's key with the order's version and the host
in the `info`, and signed by the sensor (kind `hits`). `Beat-Order` is the order's version. `Beat-Batch` names the batch,
and stays the same when it is sent again, so a batch that arrives twice is one. The sensor sends a batch until the
service says it is stored. Up to 1000 hits wait in memory meanwhile. Past that, new ones are not kept, and `lost` says
how many. A restart of the sensor loses those that wait.

**The heartbeat** says how the order is doing, in `order`: `version`, `owner`, `state` (`starting`, `watching`,
`failing`, `ended` or `refused`), `why`, `restarts`, `refused` (the last order not taken: its `version` and `why`),
`waiting` and `series_s` (how far back, in seconds at least, a question can read what each series did: the
`series-since` pack; absent on older sensors). It is null on a sensor that cannot run one: questions there do not run in systemd units. A sensor sends a
heartbeat at once when any of this changes. So setting an order ends as a survey does, with each host accounted for: it
runs the order, refused it, cannot run it, is up and said nothing, or is down.

## Blobs

- **Canonical JSON:** sorted keys, no whitespace, UTF-8. Writers write it; receivers hash the bytes they got
  (SHA-256, hex). Blobs written by both sides avoid floats, which Python and Rust format differently.
- **C17. A question's hash covers exactly what it asks:** `{v: 1, name, source, libraries, params}`. An answer's hash
  covers only what the sensor said: its records or its error, and gate 1's report when it found something. Who
  answered, when, and with which version are headers, so identical answers from many hosts are one blob.
  `params` is a JSON object (at most 64 KiB) the probe reads with `params()` (`docs/probes.md` B11e): the same
  source with other params is another question of the same code. A sensor refuses a question with `libraries`
  (not built yet), and one whose `params` is not an object; older sensors refuse any `params` ("not supported by
  this sensor yet").

## Signatures

- **One rule:** an Ed25519 signature covers the message's kind (`ask`, `ack`, `answer`, `heartbeat`, `enroll`,
  `bus`, `order`, `hits`), all its other `Beat-*` headers, and the payload's hash, as canonical JSON (`signed_bytes`). A header given
  twice is refused.
- **C14. A question carries two signatures over the same bytes:** the member's (`Beat-Signature`) and the
  collector's (`Beat-Countersignature`). `Beat-Key`, the survey's public key, is the collector's, so a member cannot
  put in one of their own and receive answers that skip the service's checks.
- **C16. Answers and acks are signed by the sensor,** so they keep their origin through the bus and the store.
- **Member credentials** (H16): `{kind: "member", name, key, not_before, not_after, issuer}`, signed by an org root
  over canonical JSON, carried base64 in `Beat-Cred`.
- **The deny list** (H16): `{v: 1, kind: "deny", deny: {seq, issued, issuer, entries: [{name, before, until}]}}`,
  signed by a root. A credential named in an entry and issued before `before` is refused; the entry can go after
  `until`.

## Sealing

Each answer is sealed to its survey's key with HPKE (RFC 9180), base mode: X25519, HKDF-SHA256, ChaCha20-Poly1305.
The payload is the encapsulated key followed by the ciphertext; the `info` binds the survey and the target. The
answer's hash is not on the bus (equal answers would show as equal there); the collector hashes what it opened.

## Keys on a host

Raw 32-byte keys in base64, one per file.

| Path | What |
| --- | --- |
| `/var/lib/beat-sensor/keys/sensor.key` | the sensor's signing key, root only (`beat-sensor keygen`); hidden from questions |
| `/etc/beat-sensor/roots/<name>.pub` | the org roots it obeys (`configure --org-root`) |
| `/etc/beat-sensor/collectors/<name>.pub` | the collector keys that must countersign (from the service, at `configure`) |
| `/var/lib/beat-sensor/state/deny.json` | the newest deny list it has taken |
| `/var/lib/beat-sensor/state/order.json` | the standing order it holds, as it was signed |

Any key in a directory counts, so a key is rotated by adding the new one, switching, then removing the old.

## Enrolment (HTTPS)

`<api>` is the sensor's `--api`: the org's address on the service. A service that serves many orgs puts each under
`/o/<org>` (`https://api.walkthebeat.ai/o/<org>`), and `beat sensors add` prints it. The org id in it is not a secret:
it only finds the org, and what the sensor gets there still needs that org's approval, token or trust policy.

- `GET <api>/v1/sensor-config`, open: the bus to connect to and the collector's public keys.
- `POST <api>/v1/enroll`, open: `{request, signature}`, the request being the sensor's name, public key, host name
  and time, plus a rollout token or an identity token when it has one, signed with the sensor's key (kind `enroll`).
  The answer is a code to approve, or `enrolled` (`sensor/src/enroll.rs`).
- `POST <api>/v2/bus-credential`, open: `{request, signature}`, the request being the sensor's name, public key,
  time (`iat`, within 5 minutes of the service's clock) and version (`sensor`), signed with the sensor's key (kind
  `bus`). The answer is `{jwt, expires, inbox}` when the key is enrolled under that name, else 403
  (`sensor/src/bus.rs`). `/v1/`, without the version, was the login of sensors before 0.3, which used JetStream: the
  service answers it 426, with an error that says to upgrade, which those sensors log at every try.

## Logins (NATS operator mode)

The service's operator key signs one account per org; the org's account key signs every login (a NATS user JWT,
`alg: ed25519-nkey`). A client sends the JWT and signs the server's nonce with the key the JWT names (`sub`).
Accounts share nothing: every subject below exists once per org, so two orgs' sensors never hear
each other's questions, and two orgs may each have a sensor of the same name.

| Login | Key | Life | Subscribe | Publish |
| --- | --- | --- | --- | --- |
| sensor `<name>` | its enrolled key | an hour | `beat.ask.all`, `beat.ask.host.<name>`, `beat.order.host.<name>`, `_INBOX_<name>.>` | `beat.ack.*`, `beat.answer.*`, `beat.heartbeat.<name>`, `beat.guide.put`, `beat.deny.get`, `beat.hits.<name>` |
| collector | the service's | a day | everything in the account | everything in the account |
| API | the service's | a day | `_INBOX_serve.>` | `beat.api.>`, `beat.cp.>` |

Accounts have no JetStream.

## Survey outcomes

**C25. An up sensor answers; one that does not is a finding.** Each target ends **answered** (ok, partial or error,
including the sensor's own `busy` and `too_large`) or **not answered**: **down** (no fresh heartbeat: one every 10 s,
stale after 35 s) or **up, no answer**. The deadline is the only clock, judged by when a message reached the
collector (stamped on receipt), not when it was processed. There is no threshold: every up sensor that did not answer
is reported.

Surveys from before 0.3 may carry `maybe_lost` and `service_loss`: then, a stream over its limit could drop answers
unread. Since 0.3 there is no stream; an answer that did not reach the collector by the deadline is in the sensor's
log ("answer not confirmed").
