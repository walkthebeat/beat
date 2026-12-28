---
name: page
description: Write or update page.md, the page that says what beat discovered on this estate, for the people who operate it. Use at the end of a discovery or an investigation, when the conversation establishes something new about these hosts, or when the SRE asks for the page.
---

# Write what beat discovered: page.md

`page.md`, at the top of this repository, is one page that lives as long as the estate. It says what was discovered here and what
happened since. Write plain text in the form below, and no HTML.

- **If `page.md` exists,** change the lines that are no longer true, add what is new, and leave the rest as it is.
- **Write from this conversation,** or else from `hosts/*/model.md`, `hosts/*/questions.md`, `incidents/` and `orders/`. Open the
  records in `facts/` only to check a value that you are about to write. Ask the hosts nothing for the page.

The reader runs these machines and knows the products. Tell them what is specific here: the actual files, values, hosts
and dates. Do not explain what a program is for in general.

    # orders-api on api-2 refuses connections

    ## Found
    - api-1, api-2
      - python (orders-api.service)
        - /etc/orders-api/orders-api.ini (orders-api.service:10)
          The two replicas have different values: pool_max is 5 on api-1 and 50 on api-2.
          - db-1:5432 (orders-api.ini:3)

    ## Happened
    - 2026-03-02 14:10 api-2 /etc/orders-api/orders-api.ini
      Changed on api-2 alone. What it was before is not known.

**The first line: what is wrong now.** People open this page many times a day, and this is what they look at first.
- One `# ` line for each problem that is there now, the worst first. At most 8 words: what fails, and where. The cause and the
  history go below, not here.
- Nothing is wrong: `# All green`, and not a word more.
- A problem that is fixed is not wrong now. When a record shows that it works again, take its line away; **Happened** keeps it.
- What is not known, not watched or could fail one day is not wrong now either. Say it under its line in **Found**.

**Found**
- First level: hosts. Hosts that run the same things with the same inputs are one line, with every name written out.
- Second level: a process, with its unit in brackets. Work that no unit names (a job, a crontab, a person) is a line too, and
  so are the host's own files that decide who gets in or where names lead.
- Below it: what the process reads, and below a file, what that file names: other files, hosts and ports. In brackets, what
  named it, as `file:line` when you know the line. If nothing named it and you found it yourself, leave the brackets out.
- One line, one thing: a file, a host and port, a process. Two files are two lines, with no `->` and no "and".
- Give each file its full path, once under each process that reads it. Every file and log in a standing order has a line, and so has
  every file you decided not to watch although it matters; say why under it.
- Leave out what a package brought and nobody changed, and what only repeats the line above.

**An explanation** is the line under an item, without a dash. One sentence, two at most, in plain words: no survey ids, no
"observed" or "inferred"; if something is likely and not certain, say "likely". Write it only where the reader
would not know it from the line itself: a value that is unusual or differs between hosts, a dependency that is not where one would
look, a consequence. Most lines have none.

**Happened**
- Date and time in UTC, one host, and the path or unit as it is written above. Then one or two sentences.
- Changes that people made, and what an investigation found. Not each start, and not the installation of the machine.
- Do not copy what the watchpoints reported (`hits` has it). After an investigation, write what it established: the
  cause, and what is known now that was not.

Write only what a record, a model or this conversation supports. If a cause is not known, say so. Never write a password, a
key or a token.

## Before you show it

- Every `# ` line is still true, by the newest record there is. If there is none, the first line is `# All green`.
- `@BEAT@ page check` finds nothing missing. It looks for each watched file and log, and for each entry under **Happened**, among
  the lines, and sends the page nowhere. When the orders are proposed and not set yet, go through `orders/` yourself.
- Every sentence is supported. Read again the ones with a number, a time or a cause.

Show the SRE what changed (`git diff page.md`). Commit it when they agree, with the rest of the work. Then run
`@BEAT@ page push`: it stores the page at the beat service, where the members of the org read it with what the watchpoints
report added to it. It sends file paths, addresses and what was found, so the SRE is asked each time. If they say no, the page
stays here.
